plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ktlint)
}

android {
    namespace = "dev.gbridge.companion"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.gbridge.companion"
        minSdk = 33
        targetSdk = 36
        versionCode = 29
        versionName = "6.5.1"
        val webClientId =
            System
                .getenv("GBRIDGE_GOOGLE_WEB_CLIENT_ID")
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?: (findProperty("gbridge.googleWebClientId") as? String)?.trim().orEmpty()
        val escapedWebClientId = webClientId.replace("\\", "\\\\").replace("\"", "\\\"")
        buildConfigField("String", "DEFAULT_GOOGLE_WEB_CLIENT_ID", "\"$escapedWebClientId\"")
    }

    flavorDimensions += "distribution"

    productFlavors {
        create("play") {
            dimension = "distribution"
            buildConfigField("boolean", "ALLOW_ALL_FILES_PERMISSION", "false")
            buildConfigField("String", "DISTRIBUTION_CHANNEL", "\"google_play\"")
        }
        create("full") {
            dimension = "distribution"
            buildConfigField("boolean", "ALLOW_ALL_FILES_PERMISSION", "true")
            buildConfigField("String", "DISTRIBUTION_CHANNEL", "\"github_direct\"")
        }
    }

    signingConfigs {
        val keystorePath = System.getenv("GBRIDGE_UPLOAD_KEYSTORE_PATH")
        if (!keystorePath.isNullOrBlank() && file(keystorePath).exists()) {
            create("upload") {
                storeFile = file(keystorePath)
                storePassword = System.getenv("GBRIDGE_UPLOAD_STORE_PASSWORD").orEmpty()
                keyAlias = System.getenv("GBRIDGE_UPLOAD_KEY_ALIAS").orEmpty()
                keyPassword = System.getenv("GBRIDGE_UPLOAD_KEY_PASSWORD").orEmpty()
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfigs.findByName("upload")?.let { signingConfig = it }
        }
    }

    packaging {
        resources {
            excludes +=
                setOf(
                    "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                    "META-INF/*.SF",
                    "META-INF/*.DSA",
                    "META-INF/*.RSA",
                )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.credentials)
    implementation(libs.androidx.credentials.play.services.auth)
    implementation(libs.google.identity.googleid)
    implementation(libs.bouncycastle.prov)

    testImplementation(libs.junit)
    testImplementation(libs.org.json)
}
