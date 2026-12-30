plugins {
    id("com.android.application")
}

android {
    namespace = "com.jeevesh415.blutoothconnector"
    compileSdk = 36

    val rawVersionCode = System.getenv("ANDROID_VERSION_CODE")
    val configuredVersionCode = if (rawVersionCode.isNullOrBlank()) {
        8
    } else {
        rawVersionCode.toIntOrNull()?.takeIf { it > 0 }
            ?: throw GradleException("ANDROID_VERSION_CODE must be a positive integer, got: $rawVersionCode")
    }
    val configuredVersionName = System.getenv("ANDROID_VERSION_NAME")
        ?.takeIf { it.isNotBlank() }
        ?: "0.8.0"

    defaultConfig {
        applicationId = "com.jeevesh415.blutoothconnector"
        minSdk = 29
        targetSdk = 36
        versionCode = configuredVersionCode
        versionName = configuredVersionName
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    val releaseKeystorePath = System.getenv("ANDROID_KEYSTORE_PATH")
    val releaseKeystorePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
    val releaseKeyAlias = System.getenv("ANDROID_KEY_ALIAS")
    val releaseKeyPassword = System.getenv("ANDROID_KEY_PASSWORD")
    val signingVars = listOf(
        releaseKeystorePath,
        releaseKeystorePassword,
        releaseKeyAlias,
        releaseKeyPassword
    )
    val hasAllSigningVars = signingVars.all { !it.isNullOrBlank() }
    val hasAnySigningVar = signingVars.any { !it.isNullOrBlank() }

    if (hasAnySigningVar && !hasAllSigningVars) {
        throw GradleException(
            "Partial Android release signing configuration detected; set all 4 ANDROID_KEY* env vars or none."
        )
    }
    if (hasAllSigningVars && !file(releaseKeystorePath!!).isFile) {
        throw GradleException("ANDROID_KEYSTORE_PATH does not exist: $releaseKeystorePath")
    }

    signingConfigs {
        if (hasAllSigningVars) {
            create("release") {
                storeFile = file(releaseKeystorePath!!)
                storePassword = releaseKeystorePassword!!
                keyAlias = releaseKeyAlias!!
                keyPassword = releaseKeyPassword!!
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (hasAllSigningVars) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }
}

dependencies {
    implementation("io.github.webrtc-sdk:android:150.7871.10")
    testImplementation("junit:junit:4.13.2")
}