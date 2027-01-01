plugins {
    java
}

group = "io.github.j0ey17.bypass"
version = "2.6.2"

repositories {
    mavenCentral()
}

dependencies {
    compileOnly("net.portswigger.burp.extensions:montoya-api:2026.7")
    testImplementation("net.portswigger.burp.extensions:montoya-api:2026.7")
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

tasks.jar {
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(configurations.runtimeClasspath.get().filter { it.isDirectory })
    from(configurations.runtimeClasspath.get().filterNot { it.isDirectory }.map { zipTree(it) })
}

tasks.register<JavaExec>("verifyCore") {
    group = "verification"
    description = "Runs pure-logic verification for payloads, classifier, request builder and HAR export"
    dependsOn(tasks.named("testClasses"))
    classpath = sourceSets["test"].runtimeClasspath + configurations.compileClasspath.get()
    mainClass.set("io.github.j0ey17.bypass.VerificationMain")
    workingDir = projectDir
}
