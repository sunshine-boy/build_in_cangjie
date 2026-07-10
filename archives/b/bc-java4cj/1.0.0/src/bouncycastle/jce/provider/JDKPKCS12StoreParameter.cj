// JDKPKCS12StoreParameter.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JDKPKCS12StoreParameter
// 模块: bouncycastle::jce::provider

use std::io
use std::security

class JDKPKCS12StoreParameter {

    public func getOutputStream(): OutputStream {
    return outputStream
    }

    public func getProtectionParameter(): ProtectionParameter {
    return protectionParameter
    }

    public func isUseDEREncoding(): Bool {
    return useDEREncoding
    }

    public func isOverwriteFriendlyName(): Bool {
    return overwriteFriendlyName
    }

    public func setOutputStream(outputStream: OutputStream) {
    this.outputStream = outputStream
    }

    public func setPassword(password: Array<Rune>) {
    this.protectionParameter = new KeyStore.PasswordProtection(password)
    }

    public func setProtectionParameter(protectionParameter: ProtectionParameter) {
    this.protectionParameter = protectionParameter
    }

    public func setUseDEREncoding(useDEREncoding: Bool) {
    this.useDEREncoding = useDEREncoding
    }

    public func setOverwriteFriendlyName(overwriteFriendlyName: Bool) {
    this.overwriteFriendlyName = overwriteFriendlyName
    }

}