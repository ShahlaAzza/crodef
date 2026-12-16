import java.io.File
import java.util.Properties
import org.gradle.api.GradleException

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android Gradle plugin.
    id("dev.flutter.flutter-gradle-plugin")
}

data class ReleaseSigningConfig(
    val storeFile: File,
    val storePassword: String,
    val keyAlias: String,
    val keyPassword: String,
    val storeType: String?,
)

val keystoreProperties = Properties()
val keystorePropertiesFile = rootProject.file("key.properties")
if (keystorePropertiesFile.exists()) {
    keystorePropertiesFile.inputStream().use { keystoreProperties.load(it) }
}

fun signingValue(propKey: String, envKey: String): String? =
    keystoreProperties.getProperty(propKey)?.trim()?.takeIf { it.isNotEmpty() }
        ?: System.getenv(envKey)?.trim()?.takeIf { it.isNotEmpty() }

val releaseStorePath = signingValue("storeFile", "CRODEF_KEYSTORE_PATH")
val releaseStorePassword = signingValue("storePassword", "CRODEF_KEYSTORE_PASSWORD")
val releaseKeyAlias = signingValue("keyAlias", "CRODEF_KEY_ALIAS")
val releaseKeyPassword = signingValue("keyPassword", "CRODEF_KEY_PASSWORD")
val releaseStoreType = keystoreProperties.getProperty("storeType")?.trim()?.takeIf { it.isNotEmpty() }

val releaseStoreFile = releaseStorePath?.let { path ->
    val appRelative = file(path)
    if (appRelative.exists()) appRelative else rootProject.file(path)
}

val releaseSigning: ReleaseSigningConfig? =
    if (releaseStoreFile != null &&
        releaseStoreFile.exists() &&
        releaseStorePassword != null &&
        releaseKeyAlias != null &&
        releaseKeyPassword != null
    ) {
        ReleaseSigningConfig(
            storeFile = releaseStoreFile,
            storePassword = releaseStorePassword,
            keyAlias = releaseKeyAlias,
            keyPassword = releaseKeyPassword,
            storeType = releaseStoreType ?: if (
                releaseStoreFile.name.endsWith(".p12", ignoreCase = true) ||
                releaseStoreFile.name.endsWith(".pfx", ignoreCase = true)
            ) {
                "PKCS12"
            } else {
                null
            },
        )
    } else {
        null
    }

val requireReleaseSigning = System.getenv("CRODEF_REQUIRE_RELEASE_SIGNING") == "true"
if (requireReleaseSigning && releaseSigning == null) {
    throw GradleException(
        "Release signing is required (CRODEF_REQUIRE_RELEASE_SIGNING=true), " +
            "but keystore file or signing credentials are missing."
    )
}

android {
    namespace = "dev.crodef.app"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "dev.crodef.app"
        minSdk = 26
        targetSdk = 35
        versionCode = flutter.versionCode
        versionName = flutter.versionName

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDirs("src/main/jniLibs")
        }
    }

    signingConfigs {
        if (releaseSigning != null) {
            create("release") {
                storeFile = releaseSigning.storeFile
                storePassword = releaseSigning.storePassword
                keyAlias = releaseSigning.keyAlias
                keyPassword = releaseSigning.keyPassword
                if (releaseSigning.storeType != null) {
                    storeType = releaseSigning.storeType
                }
            }
        }
    }

    buildTypes {
        release {
            // Use persistent release keystore when configured; fall back to debug for local/PR dev builds.
            signingConfig = if (releaseSigning != null) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}
