import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    id("maven-publish")
}

val sdkVersion = (project.findProperty("XMUSIC_SDK_VERSION") as? String)?.takeIf { it.isNotBlank() } ?: "0.1.0"
val mavenRepoDir = (project.findProperty("XMUSIC_MAVEN_DIR") as? String)?.let { file(it) }
    ?: rootProject.layout.buildDirectory.dir("maven-repo").get().asFile

android {
    namespace = "com.startips.xmusic.sdk"
    compileSdk = 36

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    publishing {
        singleVariant("release")
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    api("net.java.dev.jna:jna:5.15.0@aar")
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                groupId = "com.startips.xmusic"
                artifactId = "xmusic-sdk"
                version = sdkVersion
                from(components["release"])
            }
        }
        repositories {
            maven {
                name = "localDist"
                url = uri(mavenRepoDir)
            }
        }
    }
}
