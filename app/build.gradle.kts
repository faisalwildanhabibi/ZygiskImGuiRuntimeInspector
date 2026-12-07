plugins {
    id("com.android.library")
}

android {
    namespace = "com.localqa.zygiskimgui"
    compileSdk = 34

    defaultConfig {
        minSdk = 26
        ndk {
            abiFilters += "arm64-v8a"
        }
        externalNativeBuild {
            cmake {
                cppFlags += listOf("-std=c++20", "-O2", "-fvisibility=hidden", "-fno-rtti", "-fno-exceptions")
                arguments += listOf("-DANDROID_STL=c++_static")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
}

val copyZygiskLib by tasks.registering(Copy::class) {
    dependsOn("externalNativeBuildRelease")
    from(layout.buildDirectory.dir("intermediates/cmake/release/obj/arm64-v8a")) {
        include("libzygisk_tool.so")
        rename("libzygisk_tool.so", "arm64-v8a.so")
    }
    into(rootProject.file("module/zygisk"))
}

val assembleZygiskModule by tasks.registering(Zip::class) {
    dependsOn(copyZygiskLib)
    archiveFileName.set("ZygiskImGuiIl2cpp-v1.0.0-arm64.zip")
    destinationDirectory.set(rootProject.file("out"))
    from(rootProject.file("module"))
}
