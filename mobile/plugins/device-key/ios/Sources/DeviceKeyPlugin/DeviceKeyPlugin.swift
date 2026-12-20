import Foundation
import Capacitor
import LocalAuthentication
import Security

// Face ID sign-in for the Vodia MCP app. Each server gets its own P-256 key, made inside the
// Secure Enclave. The private key never leaves the chip, and it only signs after Face ID or
// Touch ID. Only the public key goes to the server.
@objc(DeviceKeyPlugin)
public class DeviceKeyPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "DeviceKeyPlugin"
    public let jsName = "DeviceKey"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "available", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "create", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "sign", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "remove", returnType: CAPPluginReturnPromise)
    ]

    // P-256 public keys as X9.62 points become SubjectPublicKeyInfo by adding this fixed header.
    private static let spkiHeader: [UInt8] = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
                                              0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00]

    private func tag(_ call: CAPPluginCall) -> Data? {
        guard let account = call.getString("account"), !account.isEmpty, account.count < 300 else { return nil }
        return ("com.vodia.mcp.devicekey." + account).data(using: .utf8)
    }

    @objc func available(_ call: CAPPluginCall) {
        let context = LAContext()
        var error: NSError?
        let ok = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        let kind: String
        switch context.biometryType {
        case .faceID: kind = "Face ID"
        case .touchID: kind = "Touch ID"
        case .opticID: kind = "Optic ID"
        default: kind = "Face ID"
        }
        call.resolve(["available": ok, "name": kind])
    }

    @objc func create(_ call: CAPPluginCall) {
        guard let tag = tag(call) else { return call.reject("Missing account") }
        deleteKey(tag)
        var acError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(kCFAllocatorDefault, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                           [.privateKeyUsage, .biometryCurrentSet], &acError) else {
            return call.reject("This phone can't keep a Face ID key. Set a passcode and Face ID first.")
        }
        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: access
            ]
        ]
        #if !targetEnvironment(simulator)
        attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        #endif
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let publicKey = SecKeyCopyPublicKey(key),
              let point = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            return call.reject("This phone can't keep a Face ID key. Set a passcode and Face ID first.")
        }
        call.resolve(["publicKey": DeviceKeyPlugin.base64url(Data(DeviceKeyPlugin.spkiHeader) + point)])
    }

    @objc func sign(_ call: CAPPluginCall) {
        guard let tag = tag(call), let challenge = call.getString("challenge"), let data = DeviceKeyPlugin.fromBase64url(challenge) else {
            return call.reject("Missing account or challenge")
        }
        let reason = call.getString("reason") ?? "Sign in to Vodia MCP"
        DispatchQueue.global(qos: .userInitiated).async {
            let context = LAContext()
            context.localizedReason = reason
            context.localizedFallbackTitle = ""
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrApplicationTag as String: tag,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecReturnRef as String: true,
                kSecUseAuthenticationContext as String: context
            ]
            var item: CFTypeRef?
            guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let found = item else {
                return call.reject("No Face ID key on this phone", "MISSING")
            }
            let key = found as! SecKey // swiftlint:disable:this force_cast
            var error: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data as CFData, &error) as Data? else {
                let code = (error?.takeRetainedValue() as Error?).map { ($0 as NSError).code } ?? 0
                if code == LAError.userCancel.rawValue || code == LAError.systemCancel.rawValue || code == LAError.appCancel.rawValue || code == Int(errSecUserCanceled) {
                    return call.reject("Cancelled", "CANCELLED")
                }
                return call.reject("Face ID didn't work. Try again, or sign in another way.", "FAILED")
            }
            call.resolve(["signature": DeviceKeyPlugin.base64url(signature)])
        }
    }

    @objc func remove(_ call: CAPPluginCall) {
        guard let tag = tag(call) else { return call.reject("Missing account") }
        deleteKey(tag)
        call.resolve()
    }

    private func deleteKey(_ tag: Data) {
        SecItemDelete([kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag] as CFDictionary)
    }

    static func base64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    static func fromBase64url(_ text: String) -> Data? {
        var value = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while value.count % 4 != 0 { value += "=" }
        return Data(base64Encoded: value)
    }
}
