// BCFKSLoadStoreParameter.cj — 自动翻译
// 源: org.bouncycastle.jcajce.BCFKSLoadStoreParameter
// 模块: bouncycastle::jcajce

use bouncycastle::crypto::util::PBKDF2Config
use bouncycastle::crypto::util::PBKDFConfig
use std::io
use std::security

class BCFKSLoadStoreParameter {

    public func withStorePBKDFConfig(storeConfig: PBKDFConfig): Builder {
    this.storeConfig = storeConfig
    return this
    }

    public func withStoreEncryptionAlgorithm(encAlg: EncryptionAlgorithm): Builder {
    this.encAlg = encAlg
    return this
    }

    public func withStoreMacAlgorithm(macAlg: MacAlgorithm): Builder {
    this.macAlg = macAlg
    return this
    }

    public func withCertificates(certs: Array<X509Certificate>): Builder {
    let tmp: Array<X509Certificate> = Array<X509Certificate>(certs.size)
    Array::copyOf(certs,  tmp.size)
    this.certs = tmp
    return this
    }

    public func withStoreSignatureAlgorithm(sigAlg: SignatureAlgorithm): Builder {
    this.sigAlg = sigAlg
    return this
    }

    public func build(): BCFKSLoadStoreParameter {
    return BCFKSLoadStoreParameter(this)
    }

    public func getStorePBKDFConfig(): PBKDFConfig {
    return storeConfig
    }

    public func getStoreEncryptionAlgorithm(): EncryptionAlgorithm {
    return encAlg
    }

    public func getStoreMacAlgorithm(): MacAlgorithm {
    return macAlg
    }

    public func getStoreSignatureAlgorithm(): SignatureAlgorithm {
    return sigAlg
    }

    public func getStoreSignatureKey(): Key {
    return sigKey
    }

    public func getStoreCertificates(): Array<X509Certificate> {
    return certificates
    }

    public func getCertChainValidator(): CertChainValidator {
    return validator
    }

}