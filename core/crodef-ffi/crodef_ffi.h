#ifndef CRODEF_FFI_H
#define CRODEF_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * All functions returning `char*` return a heap-allocated UTF-8 JSON envelope string:
 *   Success: {"ok":true,"data":...}
 *   Failure: {"ok":false,"error":{"code":"...","message":"..."}}
 *
 * Callers MUST release every non-null returned `char*` via `crodef_string_free(ptr)`.
 */

/* Lifecycle & State */
char* crodef_init(const char* config_json);
char* crodef_shutdown(void);
char* crodef_get_state_json(void);
char* crodef_set_device_name(const char* name);

/* Host & Shares */
char* crodef_start_host(void);
char* crodef_stop_host(void);
char* crodef_add_share(const char* share_json);
char* crodef_remove_share(const char* share_id);
char* crodef_set_share_access(
    const char* share_id,
    const char* device_id_or_null,
    const char* access_level
);

/* Pairing */
char* crodef_start_qr_pairing(uint16_t port);
char* crodef_join_qr_pairing(const char* qr_uri);
char* crodef_start_sas_pairing(const char* peer_json);
char* crodef_approve_sas_pairing(const char* session_id, bool approve);

/* Discovery & Trust */
char* crodef_list_discovered_peers(void);
char* crodef_inject_discovered_peer(const char* peer_json);
char* crodef_remove_discovered_peer(const char* device_id);
char* crodef_list_trusted_devices(void);
char* crodef_revoke_device(const char* device_id);
char* crodef_disconnect_peer(const char* device_id);

/* Desktop & Mobile Mounts + WebDAV Hub */
char* crodef_mount_device(const char* device_id, const char* mount_opts_json);
char* crodef_unmount_device(const char* device_id);
char* crodef_desktop_env_status(void);
char* crodef_rotate_webdav_password(void);

/* Local Folder Mirrors */
char* crodef_configure_mirror(const char* config_json);
char* crodef_remove_mirror(const char* device_id, bool delete_local_files);
char* crodef_sync_mirror_now(const char* device_id);
char* crodef_list_mirrors(void);

/* Client FS */
char* crodef_client_stat(const char* device_id, const char* vpath);
char* crodef_client_readdir(const char* device_id, const char* vpath);
char* crodef_client_read_at(
    const char* device_id,
    const char* vpath,
    uint64_t offset,
    uint8_t* buf,
    size_t buf_len,
    size_t* out_read
);
char* crodef_client_write_at(
    const char* device_id,
    const char* vpath,
    uint64_t offset,
    const uint8_t* data,
    size_t data_len,
    size_t* out_written
);
char* crodef_client_create(const char* device_id, const char* vpath, bool is_dir_or_file);
char* crodef_client_mkdir(const char* device_id, const char* vpath);
char* crodef_client_rename(const char* device_id, const char* old_vpath, const char* new_vpath);
char* crodef_client_delete(const char* device_id, const char* vpath, bool recursive);

/* Memory Management */
void crodef_string_free(char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* CRODEF_FFI_H */
