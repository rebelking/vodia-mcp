// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "VodiaDeviceKey",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "VodiaDeviceKey", targets: ["DeviceKeyPlugin"])
    ],
    dependencies: [
        .package(url: "https://github.com/ionic-team/capacitor.git", from: "9.0.0")
    ],
    targets: [
        .target(
            name: "DeviceKeyPlugin",
            dependencies: [.product(name: "Capacitor", package: "capacitor")],
            path: "ios/Sources/DeviceKeyPlugin")
    ]
)
