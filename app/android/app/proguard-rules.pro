# Keep JNI entrypoints and reverse-JNI callbacks invoked from libcrodef_ffi.so
-keep class dev.crodef.app.CrodefNativeBridge {
    *;
}
-keep class dev.crodef.app.SafStorageBridge {
    *;
}
-keep class dev.crodef.app.CrodefDocumentsProvider {
    *;
}
-keep class dev.crodef.app.CrodefHostService {
    *;
}
-keep class dev.crodef.app.CrodefNsdHelper {
    *;
}
-keep class dev.crodef.app.PosixStorageBridge {
    *;
}
