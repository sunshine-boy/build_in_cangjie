// PKCS12StoreParameter.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PKCS12StoreParameter
// 模块: bouncycastle::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PBMAC1Params
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::util::Arrays
use std::io
use std::security

class PKCS12StoreParameter {

    public func setIterationCount(iterationCount: Int64): PBMAC1WithPBKDF2Builder {
    this.iterationCount = iterationCount
    return this
    }

    public func setSalt(salt: Array<Int8>): PBMAC1WithPBKDF2Builder {
    this.salt = Arrays.clone(salt)
    return this
    }

    public func setKeySize(keySizeinBits: Int64): PBMAC1WithPBKDF2Builder {
    this.keySizeinBits = keySizeinBits
    return this
    }

    public func setPrf(prf: ASN1ObjectIdentifier): PBMAC1WithPBKDF2Builder {
    this.prf = prf
    return this
    }

    public func setMac(mac: ASN1ObjectIdentifier): PBMAC1WithPBKDF2Builder {
    this.mac = mac
    return this
    }

    public func build(): AlgorithmIdentifier {
    if (salt == null)            {
                throw new IllegalStateException("salt must be non-null") {
    }
    let pbkdf2Params: PBKDF2Params = new PBKDF2Params(salt, iterationCount, keySizeinBits,                new AlgorithmIdentifier(prf))
    let keyDevFunc: AlgorithmIdentifier = AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBKDF2, pbkdf2Params)
    let authScheme: AlgorithmIdentifier = AlgorithmIdentifier(mac)
    let pbmac1Params: PBMAC1Params = PBMAC1Params(keyDevFunc, authScheme)
    return AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBMAC1, pbmac1Params)
    }

    static public func pbmac1WithPBKDF2Builder(): PBMAC1WithPBKDF2Builder {
    return PBMAC1WithPBKDF2Builder()
    }

    public func setDEREncoding(enable: Bool): Builder {
    this.forDEREncoding = enable
    return this
    }

    public func setOverwriteFriendlyName(enable: Bool): Builder {
    this.overwriteFriendlyName = enable
    return this
    }

    public func setUseISO8859d1ForDecryption(enable: Bool): Builder {
    this.useISO8859d1ForDecryption = enable
    return this
    }

    public func setMacAlgorithm(macAlgorithm: AlgorithmIdentifier): Builder {
    this.macAlgorithm = macAlgorithm
    return this
    }

    static public func builder(out: OutputStream, password: Array<Rune>): Builder {
    return builder(out, new KeyStore.PasswordProtection(password))
    }

    public func getOutputStream(): OutputStream {
    return out
    }

    public func getProtectionParameter(): ProtectionParameter {
    return protectionParameter
    }

    public func isForDEREncoding(): Bool {
    return forDEREncoding
    }

    public func isOverwriteFriendlyName(): Bool {
    return overwriteFriendlyName
    }

    public func getMacAlgorithm(): AlgorithmIdentifier {
    return macAlgorithm
    }

    public func useISO8859d1ForDecryption(): Bool {
    return useISO8859d1ForDecryption
    }

}