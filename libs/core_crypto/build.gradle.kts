plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.androidKmpLibrary)
    alias(libs.plugins.androidLint)
    alias(libs.plugins.kotlinSerialization)
    id("uangku.maven-publish")
}

kotlin {

    // Target declarations - add or remove as needed below. These define
    // which platforms this KMP module supports.
    // See: https://kotlinlang.org/docs/multiplatform-discover-project.html#targets
    androidLibrary {
        namespace = "com.oratakashi.uangku.core.libs.core_crypto"
        compileSdk = 36
        minSdk = 24

        withHostTestBuilder {
        }

        withDeviceTestBuilder {
            sourceSetTreeName = "test"
        }.configure {
            instrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        }
    }

    // For iOS targets, this is also where you should
    // configure native binary output. For more information, see:
    // https://kotlinlang.org/docs/multiplatform-build-native-binaries.html#build-xcframeworks

    // A step-by-step guide on how to include this library in an XCode
    // project can be found here:
    // https://developer.android.com/kotlin/multiplatform/migrate
    val xcfName = "libs:core_cryptoKit"

    iosX64 {
        binaries.framework {
            baseName = xcfName
        }
    }

    iosArm64 {
        binaries.framework {
            baseName = xcfName
        }
    }

    iosSimulatorArm64 {
        binaries.framework {
            baseName = xcfName
        }
    }

    // Web (Vue/Vite + TypeScript) consumer. Kotlin/JS, not wasmJs: @JsExport on wasmJs cannot
    // export classes, while the JS target gets the WebCrypto provider natively.
    js(IR) {
        outputModuleName = "uangku-core-crypto"
        browser()
        nodejs {
            testTask {
                // The KDF vector gate runs PBKDF2 at the real 600k iterations.
                useMocha { timeout = "120s" }
            }
        }
        binaries.library()
        generateTypeScriptDefinitions()
        useEsModules()
        // npm semver form of VERSION_NAME: 0.0.1-SNAPSHOT -> 0.0.1-snapshot.0. CI overrides it with
        // -PNPM_VERSION (npm never accepts the same version twice, so every snapshot publish needs a
        // unique suffix). Resolved to plain Strings here so the packageJson action captures no
        // Project (configuration cache).
        val npmVersion = providers.gradleProperty("NPM_VERSION").orNull
            ?: providers.gradleProperty("VERSION_NAME").get().replace("-SNAPSHOT", "-snapshot.0")
        val repoUrl = providers.gradleProperty("POM_URL").get()
        compilations["main"].packageJson {
            name = "@uangku/core-crypto"
            version = npmVersion
            customField("description", "Uangku 2SKD crypto toolkit (Kotlin/JS over WebCrypto)")
            customField("license", "MIT")
            customField("type", "module")
            // npm trusted publishing (OIDC) rejects the publish unless this matches the GitHub repo.
            customField(
                "repository",
                mapOf("type" to "git", "url" to "git+$repoUrl.git", "directory" to "libs/core_crypto"),
            )
            customField(
                "exports",
                mapOf(
                    "." to mapOf(
                        "types" to "./uangku-core-crypto.d.mts",
                        "import" to "./uangku-core-crypto.mjs",
                    ),
                ),
            )
            // Scoped packages default to restricted (paid); publish as public.
            customField("publishConfig", mapOf("access" to "public"))
        }
    }

    // `mobileMain` = android + ios. Holds everything Koin-shaped so the JS target never pulls
    // koin-compose. Declared through the hierarchy template (not manual dependsOn, which would
    // silently disable the default template and orphan iosMain).
    @OptIn(org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi::class)
    applyDefaultHierarchyTemplate {
        common {
            group("mobile") {
                withCompilations {
                    it.target.platformType == org.jetbrains.kotlin.gradle.plugin.KotlinPlatformType.androidJvm
                }
                group("ios") { withIos() }
            }
        }
    }

    // Source set declarations.
    // Declaring a target automatically creates a source set with the same name. By default, the
    // Kotlin Gradle Plugin creates additional source sets that depend on each other, since it is
    // common to share sources between related targets.
    // See: https://kotlinlang.org/docs/multiplatform-hierarchy.html
    sourceSets {
        commonMain {
            dependencies {
                implementation(libs.kotlin.stdlib)
                implementation(libs.kotlinx.coroutines.core)
                // api (not implementation): guards the cryptography-kotlin provider
                // @EagerInitialization registration hook against Kotlin/Native DCE.
                api(libs.bundles.cryptography)
                implementation(libs.kotlinx.serialization.json)
            }
        }

        commonTest {
            dependencies {
                implementation(libs.kotlin.test)
                implementation(libs.kotlinx.coroutines.core)
                implementation(libs.kotlinx.coroutines.test)
            }
        }

        getByName("mobileMain") {
            dependencies {
                api(project.dependencies.platform(libs.koin.bom))
                api(libs.bundles.koin)
            }
        }

        androidMain {
            dependencies {
                implementation(libs.kotlinx.coroutines.android)
                // CryptographyProvider.JDK(provider): EcdsaSigner pins Conscrypt on devices.
                implementation(libs.cryptography.provider.jdk)
            }
        }

        getByName("androidDeviceTest") {
            dependencies {
                implementation(libs.androidx.testExt.junit)
                implementation(libs.androidx.runner)
            }
        }

        iosMain {
            dependencies {
                // iOS dependencies are provided by the native SDK
            }
        }
    }

}

// cryptography-kotlin 0.6.0 is built with Kotlin 2.3.20 and drags kotlin-stdlib/kotlin-dom-api-compat
// 2.3.20 into the JS classpath. Unlike JVM (stdlib is just a jar) and Native (stdlib ships with the
// compiler), the JS IR linker is version-locked to its stdlib: a 2.3.0 compiler crashes in
// JsIrBackendContext ("List is empty") on a 2.3.20 stdlib. Pin the JS configurations back to the
// compiler's own version; drop this once the catalog's `kotlin` is ≥ 2.3.20.
configurations.matching { it.name.startsWith("js") }.configureEach {
    resolutionStrategy.eachDependency {
        if (requested.group == "org.jetbrains.kotlin" &&
            requested.name in setOf("kotlin-stdlib", "kotlin-stdlib-js", "kotlin-dom-api-compat", "kotlin-test", "kotlin-test-js")
        ) {
            useVersion(libs.versions.kotlin.get())
            because("JS IR linker must match the Kotlin compiler version")
        }
    }
}

// Gradle doesn't stream a test task's captured stdout/stderr to the CI console by default
// (Kotlin/Native's iosSimulatorArm64Test included, since KotlinNativeTest extends AbstractTestTask
// and follows the same testLogging defaults as the JVM Test task). Without this, a test that
// diagnoses itself via println is invisible in CI.
tasks.withType<org.gradle.api.tasks.testing.AbstractTestTask>().configureEach {
    testLogging {
        showStandardStreams = true
    }
}

// The simulator test task defaults to `standalone = true`, which runs the binary as
// `xcrun simctl spawn --standalone <device> test.kexe` — never bootstrapped into the simulator's
// launchd, so the process cannot reach system services at all. Opting out is the correct
// configuration for any test that talks to the simulator; it requires a booted device, which CI
// boots before invoking this task. Note this does not by itself grant Keychain access: the test
// binary still carries no entitlement — see the KDoc on KeychainSecureStorage.
tasks.withType<org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeSimulatorTest>()
    .configureEach {
        standalone.set(false)
        device.set("booted")
    }