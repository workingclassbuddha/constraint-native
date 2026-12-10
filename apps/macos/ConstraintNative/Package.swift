// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "ConstraintNative",
  platforms: [.macOS(.v14)],
  products: [
    .executable(name: "ConstraintNative", targets: ["ConstraintNative"]),
    .executable(name: "ConstraintNativeStrictRunner", targets: ["ConstraintNativeStrictRunner"])
  ],
  targets: [
    .executableTarget(
      name: "ConstraintNative",
      linkerSettings: [.linkedFramework("Security")]
    ),
    .executableTarget(
      name: "ConstraintNativeStrictRunner"
    ),
    .testTarget(
      name: "ConstraintNativeTests",
      dependencies: ["ConstraintNative"]
    )
  ]
)
