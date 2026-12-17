use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use crodef_types::{CrodefError, OsType, Result, VfsDirEntry, VfsMetadata};
use jni::errors::{Error as JniError, ThrowRuntimeExAndDefault};
use jni::objects::{JByteArray, JClass, JObject, JString};
use jni::refs::Global;
use jni::sys::{jboolean, jint, jlong};
use jni::vm::JavaVM;
use jni::strings::JNIString;
use jni::{jni_sig, jni_str, Env, EnvUnowned, JValue, JValueOwned};
use serde::Deserialize;

use crate::envelope::{code_to_crodef_error, crodef_err_json, ok_json};
use crate::node::{CrodefNode, InitConfig};
use crate::saf::SafBridgeDispatcher;

fn default_none<T>() -> Option<T> {
    None
}

#[derive(Deserialize)]
struct SafEnvelope<T> {
    ok: bool,
    #[serde(default = "default_none")]
    data: Option<T>,
    #[serde(default)]
    error: Option<SafErrorBody>,
}

#[derive(Deserialize)]
struct SafErrorBody {
    code: String,
    message: String,
}

struct JniSafInner {
    vm: JavaVM,
    saf_bridge: Global<JObject<'static>>,
}

/// Reverse-JNI [`SafBridgeDispatcher`] calling into `dev.crodef.app.SafStorageBridge`
/// via cached `JavaVM` + `Global<JObject<'static>>`.
pub struct JniSafDispatcher {
    inner: Arc<JniSafInner>,
}

impl JniSafDispatcher {
    pub fn new(vm: JavaVM, saf_bridge: Global<JObject<'static>>) -> Self {
        Self {
            inner: Arc::new(JniSafInner { vm, saf_bridge }),
        }
    }

    async fn call_json<T, F>(&self, tree_uri: &str, rel_path: &Path, op: F) -> Result<T>
    where
        T: for<'de> Deserialize<'de> + Send + 'static,
        F: FnOnce(&mut Env<'_>, &JObject<'static>, &JString<'_>, &JString<'_>) -> jni::errors::Result<String>
            + Send
            + 'static,
    {
        let inner = Arc::clone(&self.inner);
        let tree = tree_uri.to_string();
        let rel = path_to_str(rel_path)?;

        let json_str = tokio::task::spawn_blocking(move || {
            inner
                .vm
                .attach_current_thread(|env| -> jni::errors::Result<String> {
                    let j_tree = JString::from_str(env, &tree)?;
                    let j_path = JString::from_str(env, &rel)?;
                    let bridge: &JObject<'static> = inner.saf_bridge.as_ref();
                    op(env, bridge, &j_tree, &j_path)
                })
                .map_err(map_jni_error)
        })
        .await
        .map_err(|e| CrodefError::Backend(format!("SAF JNI task join error: {e}")))??;

        let envelope: SafEnvelope<T> = serde_json::from_str(&json_str)?;
        if envelope.ok {
            envelope.data.ok_or_else(|| {
                CrodefError::Backend("SAF bridge returned ok=true with missing data".into())
            })
        } else if let Some(err) = envelope.error {
            Err(code_to_crodef_error(&err.code, err.message))
        } else {
            Err(CrodefError::Backend(
                "SAF bridge returned unknown failure".into(),
            ))
        }
    }
}

#[async_trait]
impl SafBridgeDispatcher for JniSafDispatcher {
    async fn stat(&self, tree_uri: &str, rel_path: &Path) -> Result<VfsMetadata> {
        self.call_json(tree_uri, rel_path, |env, bridge, j_tree, j_path| {
            let ret = env.call_method(
                bridge,
                jni_str!("stat"),
                jni_sig!((tree_uri: JString, rel_path: JString) -> JString),
                &[JValue::Object(j_tree), JValue::Object(j_path)],
            )?;
            extract_string_ret(env, ret)
        })
        .await
    }

    async fn readdir(&self, tree_uri: &str, rel_path: &Path) -> Result<Vec<VfsDirEntry>> {
        self.call_json(tree_uri, rel_path, |env, bridge, j_tree, j_path| {
            let ret = env.call_method(
                bridge,
                jni_str!("readdir"),
                jni_sig!((tree_uri: JString, rel_path: JString) -> JString),
                &[JValue::Object(j_tree), JValue::Object(j_path)],
            )?;
            extract_string_ret(env, ret)
        })
        .await
    }

    async fn read_at(
        &self,
        tree_uri: &str,
        rel_path: &Path,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>> {
        let inner = Arc::clone(&self.inner);
        let tree = tree_uri.to_string();
        let rel = path_to_str(rel_path)?;
        let off = i64::try_from(offset)
            .map_err(|_| CrodefError::InvalidInput("read offset overflows i64".into()))?;
        let ask = i32::try_from(len).unwrap_or(i32::MAX);

        tokio::task::spawn_blocking(move || {
            inner
                .vm
                .attach_current_thread(|env| -> jni::errors::Result<Vec<u8>> {
                    let j_tree = JString::from_str(env, &tree)?;
                    let j_path = JString::from_str(env, &rel)?;
                    let bridge: &JObject<'static> = inner.saf_bridge.as_ref();
                    let ret = env.call_method(
                        bridge,
                        jni_str!("readAt"),
                        jni_sig!((tree_uri: JString, rel_path: JString, offset: jlong, len: jint) -> [jbyte]),
                        &[
                            JValue::Object(&j_tree),
                            JValue::Object(&j_path),
                            JValue::Long(off as jlong),
                            JValue::Int(ask as jint),
                        ],
                    )?;
                    let obj = ret.l()?;
                    if obj.is_null() {
                        return Ok(Vec::new());
                    }
                    let arr: JByteArray = env.cast_local::<JByteArray>(obj)?;
                    env.convert_byte_array(&arr)
                })
                .map_err(map_jni_error)
        })
        .await
        .map_err(|e| CrodefError::Backend(format!("SAF readAt JNI task failed: {e}")))?
    }

    async fn write_at(
        &self,
        tree_uri: &str,
        rel_path: &Path,
        offset: u64,
        data: &[u8],
    ) -> Result<u32> {
        let inner = Arc::clone(&self.inner);
        let tree = tree_uri.to_string();
        let rel = path_to_str(rel_path)?;
        let off = i64::try_from(offset)
            .map_err(|_| CrodefError::InvalidInput("write offset overflows i64".into()))?;
        let payload = data.to_vec();

        let written = tokio::task::spawn_blocking(move || {
            inner
                .vm
                .attach_current_thread(|env| -> jni::errors::Result<jint> {
                    let j_tree = JString::from_str(env, &tree)?;
                    let j_path = JString::from_str(env, &rel)?;
                    let j_data = env.byte_array_from_slice(&payload)?;
                    let bridge: &JObject<'static> = inner.saf_bridge.as_ref();
                    let ret = env.call_method(
                        bridge,
                        jni_str!("writeAt"),
                        jni_sig!((tree_uri: JString, rel_path: JString, offset: jlong, data: [jbyte]) -> jint),
                        &[
                            JValue::Object(&j_tree),
                            JValue::Object(&j_path),
                            JValue::Long(off as jlong),
                            JValue::Object(&j_data),
                        ],
                    )?;
                    ret.i()
                })
                .map_err(map_jni_error)
        })
        .await
        .map_err(|e| CrodefError::Backend(format!("SAF writeAt JNI task failed: {e}")))??;

        u32::try_from(written)
            .map_err(|_| CrodefError::Backend(format!("negative SAF write_at count {written}")))
    }

    async fn create_file(
        &self,
        tree_uri: &str,
        rel_path: &Path,
        _permissions: u32,
        truncate: bool,
    ) -> Result<()> {
        let _: serde_json::Value = self
            .call_json(tree_uri, rel_path, move |env, bridge, j_tree, j_path| {
                let ret = env.call_method(
                    bridge,
                    jni_str!("createFile"),
                    jni_sig!((tree_uri: JString, rel_path: JString, truncate: jboolean) -> JString),
                    &[
                        JValue::Object(j_tree),
                        JValue::Object(j_path),
                        JValue::Bool(truncate),
                    ],
                )?;
                extract_string_ret(env, ret)
            })
            .await?;
        Ok(())
    }

    async fn mkdir(&self, tree_uri: &str, rel_path: &Path, _permissions: u32) -> Result<()> {
        let _: serde_json::Value = self
            .call_json(tree_uri, rel_path, |env, bridge, j_tree, j_path| {
                let ret = env.call_method(
                    bridge,
                    jni_str!("mkdir"),
                    jni_sig!((tree_uri: JString, rel_path: JString) -> JString),
                    &[JValue::Object(j_tree), JValue::Object(j_path)],
                )?;
                extract_string_ret(env, ret)
            })
            .await?;
        Ok(())
    }

    async fn remove_file(&self, tree_uri: &str, rel_path: &Path) -> Result<()> {
        let _: serde_json::Value = self
            .call_json(tree_uri, rel_path, |env, bridge, j_tree, j_path| {
                let ret = env.call_method(
                    bridge,
                    jni_str!("removeFile"),
                    jni_sig!((tree_uri: JString, rel_path: JString) -> JString),
                    &[JValue::Object(j_tree), JValue::Object(j_path)],
                )?;
                extract_string_ret(env, ret)
            })
            .await?;
        Ok(())
    }

    async fn remove_dir(&self, tree_uri: &str, rel_path: &Path) -> Result<()> {
        let _: serde_json::Value = self
            .call_json(tree_uri, rel_path, |env, bridge, j_tree, j_path| {
                let ret = env.call_method(
                    bridge,
                    jni_str!("removeDir"),
                    jni_sig!((tree_uri: JString, rel_path: JString) -> JString),
                    &[JValue::Object(j_tree), JValue::Object(j_path)],
                )?;
                extract_string_ret(env, ret)
            })
            .await?;
        Ok(())
    }

    async fn rename(
        &self,
        tree_uri: &str,
        from_rel_path: &Path,
        to_rel_path: &Path,
    ) -> Result<()> {
        let to_rel = path_to_str(to_rel_path)?;
        let _: serde_json::Value = self
            .call_json(tree_uri, from_rel_path, move |env, bridge, j_tree, j_from| {
                let j_to = JString::from_str(env, &to_rel)?;
                let ret = env.call_method(
                    bridge,
                    jni_str!("rename"),
                    jni_sig!((tree_uri: JString, from_rel_path: JString, to_rel_path: JString) -> JString),
                    &[
                        JValue::Object(j_tree),
                        JValue::Object(j_from),
                        JValue::Object(&j_to),
                    ],
                )?;
                extract_string_ret(env, ret)
            })
            .await?;
        Ok(())
    }

    async fn truncate(&self, tree_uri: &str, rel_path: &Path, new_size: u64) -> Result<()> {
        let sz = i64::try_from(new_size)
            .map_err(|_| CrodefError::InvalidInput("truncate size overflows i64".into()))?;
        let _: serde_json::Value = self
            .call_json(tree_uri, rel_path, move |env, bridge, j_tree, j_path| {
                let ret = env.call_method(
                    bridge,
                    jni_str!("truncate"),
                    jni_sig!((tree_uri: JString, rel_path: JString, new_size: jlong) -> JString),
                    &[
                        JValue::Object(j_tree),
                        JValue::Object(j_path),
                        JValue::Long(sz as jlong),
                    ],
                )?;
                extract_string_ret(env, ret)
            })
            .await?;
        Ok(())
    }
}

fn extract_string_ret(env: &mut Env<'_>, ret: JValueOwned<'_>) -> jni::errors::Result<String> {
    let obj = ret.l()?;
    let jstr: JString = env.cast_local::<JString>(obj)?;
    jstr.try_to_string(env)
}

fn path_to_str(path: &Path) -> Result<String> {
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| CrodefError::InvalidInput("relative path must be valid UTF-8".into()))
}

fn map_jni_error(err: JniError) -> CrodefError {
    match err {
        JniError::CaughtJavaException { msg, name, .. } => {
            if let Some(rest) = msg.strip_prefix("[code:") {
                if let Some((code, message)) = rest.split_once("] ") {
                    return code_to_crodef_error(code.trim(), message.trim().to_string());
                }
            }
            CrodefError::Backend(format!("Java exception ({name}): {msg}"))
        }
        other => CrodefError::Backend(format!("JNI call failed: {other}")),
    }
}

fn envelope_from_result<T: serde::Serialize>(res: Result<T>) -> String {
    match res {
        Ok(data) => ok_json(data),
        Err(err) => crodef_err_json(&err),
    }
}

fn jstring_result<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    f: impl FnOnce(&mut Env<'_>) -> jni::errors::Result<String>,
) -> JString<'caller> {
    unowned_env
        .with_env(|env| -> jni::errors::Result<JString> {
            let out = f(env)?;
            JString::from_str(env, &out)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeInit<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    data_dir: JString<'caller>,
    device_name: JString<'caller>,
    _sdk_int: jint,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        let dir = data_dir.try_to_string(env)?;
        let name = device_name.try_to_string(env)?;
        let cfg = InitConfig {
            data_dir: Some(dir),
            device_name: Some(name),
            os: Some(OsType::Android),
            enable_mdns: Some(false),
            ..Default::default()
        };
        Ok(envelope_from_result(CrodefNode::init_global(cfg)))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeShutdown<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |_env| {
        let res = CrodefNode::shutdown_global().map(|was| serde_json::json!({ "shutdown": was }));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeRegisterSafBridge<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    saf_bridge: JObject<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        if saf_bridge.is_null() {
            return Ok(crodef_err_json(&CrodefError::InvalidInput(
                "safBridge must not be null".into(),
            )));
        }
        let vm = env.get_java_vm()?;
        let global = env.new_global_ref(&saf_bridge)?;
        let dispatcher = Arc::new(JniSafDispatcher::new(vm, global));
        let res = CrodefNode::global().and_then(|node| {
            node.register_saf_dispatcher(dispatcher)?;
            Ok(serde_json::json!({ "registered": true }))
        });
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeGetStateJson<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |_env| {
        let res = CrodefNode::global().and_then(|n| n.get_state_snapshot());
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeStartHost<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |_env| {
        let res = CrodefNode::global().and_then(|n| n.start_host());
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeStopHost<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |_env| {
        let res = CrodefNode::global()
            .and_then(|n| n.stop_host())
            .map(|stopped| serde_json::json!({ "stopped": stopped }));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeOnNsdPeerDiscovered<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    peer_json: JString<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        let raw = peer_json.try_to_string(env)?;
        let res = CrodefNode::global().and_then(|n| n.inject_discovered_peer(&raw));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeOnNsdPeerLost<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        let id = device_id.try_to_string(env)?;
        let res = CrodefNode::global()
            .and_then(|n| n.remove_discovered_peer(&id))
            .map(|removed| serde_json::json!({ "removed": removed }));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeListTrustedDevices<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |_env| {
        let res = CrodefNode::global().and_then(|n| n.list_trusted_devices());
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeClientStat<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
    vpath: JString<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        let id = device_id.try_to_string(env)?;
        let path = vpath.try_to_string(env)?;
        let res = CrodefNode::global().and_then(|n| n.client_stat(&id, &path));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeClientReaddir<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
    vpath: JString<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        let id = device_id.try_to_string(env)?;
        let path = vpath.try_to_string(env)?;
        let res = CrodefNode::global().and_then(|n| n.client_readdir(&id, &path));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeClientReadAt<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
    vpath: JString<'caller>,
    offset: jlong,
    len: jint,
) -> JByteArray<'caller> {
    unowned_env
        .with_env(|env| -> jni::errors::Result<JByteArray> {
            let id = device_id.try_to_string(env)?;
            let path = vpath.try_to_string(env)?;
            let off = u64::try_from(offset).unwrap_or(0);
            let ask = usize::try_from(len).unwrap_or(0);
            match CrodefNode::global().and_then(|n| n.client_read_at(&id, &path, off, ask)) {
                Ok(bytes) => env.byte_array_from_slice(&bytes),
                Err(err) => {
                    let msg = format!("[errno:{}] {err}", err.to_posix_errno());
                    let _ = env.throw_new(jni_str!("java/io/IOException"), JNIString::new(msg));
                    Ok(JByteArray::default())
                }
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeClientWriteAt<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
    vpath: JString<'caller>,
    offset: jlong,
    data: JByteArray<'caller>,
) -> jint {
    unowned_env
        .with_env(|env| -> jni::errors::Result<jint> {
            let id = device_id.try_to_string(env)?;
            let path = vpath.try_to_string(env)?;
            let off = u64::try_from(offset).unwrap_or(0);
            let bytes = if data.is_null() {
                Vec::new()
            } else {
                env.convert_byte_array(&data)?
            };
            match CrodefNode::global().and_then(|n| n.client_write_at(&id, &path, off, &bytes)) {
                Ok(written) => Ok(i32::try_from(written).unwrap_or(i32::MAX) as jint),
                Err(err) => Ok(-(err.to_posix_errno()) as jint),
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeClientCreate<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
    vpath: JString<'caller>,
    is_dir: jboolean,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        let id = device_id.try_to_string(env)?;
        let path = vpath.try_to_string(env)?;
        let res = CrodefNode::global()
            .and_then(|n| n.client_create(&id, &path, is_dir))
            .map(|()| serde_json::json!({ "created": true }));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeClientRename<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
    old_vpath: JString<'caller>,
    new_vpath: JString<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        let id = device_id.try_to_string(env)?;
        let old = old_vpath.try_to_string(env)?;
        let new = new_vpath.try_to_string(env)?;
        let res = CrodefNode::global()
            .and_then(|n| n.client_rename(&id, &old, &new))
            .map(|()| serde_json::json!({ "renamed": true }));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeClientDelete<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
    vpath: JString<'caller>,
    recursive: jboolean,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        let id = device_id.try_to_string(env)?;
        let path = vpath.try_to_string(env)?;
        let res = CrodefNode::global()
            .and_then(|n| n.client_delete(&id, &path, recursive))
            .map(|()| serde_json::json!({ "deleted": true }));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeClientTruncate<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
    vpath: JString<'caller>,
    new_size: jlong,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        let id = device_id.try_to_string(env)?;
        let path = vpath.try_to_string(env)?;
        let sz = u64::try_from(new_size).unwrap_or(0);
        let res = CrodefNode::global()
            .and_then(|n| n.client_truncate(&id, &path, sz))
            .map(|()| serde_json::json!({ "truncated": sz }));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeAddShare<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    share_json: JString<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        let raw = share_json.try_to_string(env)?;
        let res = CrodefNode::global().and_then(|n| n.add_share(&raw));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeMountDevice<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
    opts_json: JString<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        if device_id.is_null() {
            return Ok(crodef_err_json(&CrodefError::InvalidInput(
                "device_id must not be null".into(),
            )));
        }
        let id = device_id.try_to_string(env)?;
        let opts = if opts_json.is_null() {
            None
        } else {
            Some(opts_json.try_to_string(env)?)
        };
        let res = CrodefNode::global().and_then(|n| n.mount_device(&id, opts.as_deref()));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeUnmountDevice<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        if device_id.is_null() {
            return Ok(crodef_err_json(&CrodefError::InvalidInput(
                "device_id must not be null".into(),
            )));
        }
        let id = device_id.try_to_string(env)?;
        let res = CrodefNode::global()
            .and_then(|n| n.unmount_device(&id))
            .map(|unmounted| serde_json::json!({ "unmounted": unmounted }));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeUnmountAll<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |_env| {
        let res = CrodefNode::global()
            .and_then(|n| n.unmount_all())
            .map(|count| serde_json::json!({ "unmounted": count }));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeConfigureMirror<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    config_json: JString<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        if config_json.is_null() {
            return Ok(crodef_err_json(&CrodefError::InvalidInput(
                "config_json must not be null".into(),
            )));
        }
        let raw = config_json.try_to_string(env)?;
        let res = CrodefNode::global().and_then(|n| n.configure_mirror(&raw));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeRemoveMirror<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
    delete_local_files: jboolean,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        if device_id.is_null() {
            return Ok(crodef_err_json(&CrodefError::InvalidInput(
                "device_id must not be null".into(),
            )));
        }
        let id = device_id.try_to_string(env)?;
        let res = CrodefNode::global()
            .and_then(|n| n.remove_mirror(&id, delete_local_files))
            .map(|removed| serde_json::json!({ "removed": removed }));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeSyncMirrorNow<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    device_id: JString<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |env| {
        if device_id.is_null() {
            return Ok(crodef_err_json(&CrodefError::InvalidInput(
                "device_id must not be null".into(),
            )));
        }
        let id = device_id.try_to_string(env)?;
        let res = CrodefNode::global().and_then(|n| n.sync_mirror_now(&id));
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeListMirrors<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |_env| {
        let res = CrodefNode::global().and_then(|n| n.list_mirrors());
        Ok(envelope_from_result(res))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_crodef_app_CrodefNativeBridge_nativeRotateWebdavPassword<'caller>(
    unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    jstring_result(unowned_env, |_env| {
        let res = CrodefNode::global().and_then(|n| n.rotate_webdav_password());
        Ok(envelope_from_result(res))
    })
}
