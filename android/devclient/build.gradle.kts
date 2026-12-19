// Test fixture only (see android/README.md): a plain-Views login screen for exercising Keylet's autofill.
plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "app.keylet.devclient"
    compileSdk = 37

    defaultConfig {
        applicationId = "app.keylet.devclient"
        minSdk = 30
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}
