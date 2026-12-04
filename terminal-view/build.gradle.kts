plugins {
    id("com.android.library")
}

android {
    namespace = "com.termux.view"
    compileSdk = 36

    defaultConfig {
        minSdk = 26
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

// The terminal-view sources are vendored from termux/termux-app v0.118.3
// (terminal-view module); keep the emulator dependency at the same tag so the
// two halves of the emulator have matching APIs.
dependencies {
    implementation("androidx.annotation:annotation:1.9.1")
    api("com.github.termux.termux-app:terminal-emulator:v0.118.3")
}
