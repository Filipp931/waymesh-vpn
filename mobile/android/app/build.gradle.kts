plugins {
    id("com.android.application") version "8.9.2"
    id("org.jetbrains.kotlin.android") version "2.1.21"
}

val abi = providers.gradleProperty("abi").orElse("arm64-v8a").get()
require(abi == "arm64-v8a" || abi == "x86_64")

android {
    namespace = "com.waymesh.vpn"
    compileSdk = 35
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.waymesh.vpn"
        minSdk = 33
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        ndk { abiFilters += abi }
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    sourceSets["main"].jniLibs.srcDir(rootProject.file("build/jniLibs"))
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin { jvmToolchain(17) }

dependencies {
    implementation("com.google.code.gson:gson:2.13.1")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
}

val checkTunnel by tasks.registering {
    val library = rootProject.file("build/jniLibs/$abi/libwaymesh_mobile.so")
    doLast {
        check(library.length() > 0) { "Run bash build-native.sh before packaging the APK." }
    }
}
tasks.matching { it.name == "mergeDebugNativeLibs" || it.name == "mergeReleaseNativeLibs" }
    .configureEach { dependsOn(checkTunnel) }

tasks.register("runtimeNotices") {
    val runtime = configurations.named("debugRuntimeClasspath")
    val output = rootProject.file("build/android-licenses.txt")
    doLast {
        val artifacts = runtime.get().resolvedConfiguration.resolvedArtifacts
            .map { it.moduleVersion.id.toString() }.toSortedSet()
        check(artifacts == setOf(
            "org.jetbrains.kotlin:kotlin-stdlib:2.1.21",
            "org.jetbrains:annotations:13.0",
            "com.google.code.gson:gson:2.13.1",
            "com.google.errorprone:error_prone_annotations:2.38.0"
        )) { "Review runtime licenses before packaging." }
        output.parentFile.mkdirs()
        output.writeText(buildString {
            appendLine("Android runtime libraries, Apache License 2.0")
            appendLine("See waymesh-mobile-licenses.txt for the license text.")
            for (id in artifacts) {
                val (group, name, version) = id.split(':')
                appendLine(id)
                appendLine("https://repo.maven.apache.org/maven2/${group.replace('.', '/')}/$name/$version/$name-$version-sources.jar")
            }
        })
    }
}
