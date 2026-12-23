import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("org.jetbrains.kotlin.jvm")
    id("maven-publish")
}

val sdkVersion = (project.findProperty("XMUSIC_SDK_VERSION") as? String)?.takeIf { it.isNotBlank() } ?: "0.1.0"
val mavenRepoDir = (project.findProperty("XMUSIC_MAVEN_DIR") as? String)?.let { file(it) }
    ?: rootProject.layout.buildDirectory.dir("maven-repo").get().asFile

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    api("net.java.dev.jna:jna:5.15.0")
    testImplementation("junit:junit:4.13.2")
}

publishing {
    publications {
        create<MavenPublication>("jvm") {
            groupId = "com.startips.xmusic"
            artifactId = "xmusic-sdk-jvm"
            version = sdkVersion
            from(components["java"])
        }
    }
    repositories {
        maven {
            name = "localDist"
            url = uri(mavenRepoDir)
        }
    }
}
