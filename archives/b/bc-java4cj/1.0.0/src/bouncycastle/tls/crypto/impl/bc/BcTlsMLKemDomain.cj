// BcTlsMLKemDomain.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsMLKemDomain
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::generators::MLKEMKeyPairGenerator
use bouncycastle::crypto::kems::MLKEMExtractor
use bouncycastle::crypto::kems::MLKEMGenerator
use bouncycastle::crypto::params::MLKEMKeyGenerationParameters
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsKemConfig
use bouncycastle::tls::crypto::TlsKemDomain

class BcTlsMLKemDomain {

    static public func getDomainParameters(kemConfig: TlsKemConfig): MLKEMParameters {
    match (kemConfig.getNamedGroup())        {
        case NamedGroup.OQS_mlkem512:
        case NamedGroup.MLKEM512:
            return MLKEMParameters.ml_kem_512;
        case NamedGroup.OQS_mlkem768:
        case NamedGroup.MLKEM768:
            return MLKEMParameters.ml_kem_768;
        case NamedGroup.OQS_mlkem1024:
        case NamedGroup.MLKEM1024:
            return MLKEMParameters.ml_kem_1024;
        default:
            throw new IllegalArgumentException("No ML-KEM configuration provided") {
    }
    }

    public func adoptLocalSecret(secret: Array<Int8>): BcTlsSecret {
    return crypto.adoptLocalSecret(secret)
    }

    public func createKem(): TlsAgreement {
    return BcTlsMLKem(this)
    }

    public func decapsulate(privateKey: MLKEMPrivateKeyParameters, ciphertext: Array<Int8>): BcTlsSecret {
    let kemExtract: MLKEMExtractor = MLKEMExtractor(privateKey)
    let secret: Array<Int8> = kemExtract.extractSecret(ciphertext)
    return adoptLocalSecret(secret)
    }

    public func decodePublicKey(encoding: Array<Int8>): MLKEMPublicKeyParameters {
    return MLKEMPublicKeyParameters(domainParameters, encoding)
    }

    public func encapsulate(publicKey: MLKEMPublicKeyParameters): SecretWithEncapsulation {
    let kemGen: MLKEMGenerator = new MLKEMGenerator(crypto.getSecureRandom())
    return kemGen.generateEncapsulated(publicKey)
    }

    public func encodePublicKey(publicKey: MLKEMPublicKeyParameters): Array<Int8> {
    return publicKey.getEncoded()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let keyPairGenerator: MLKEMKeyPairGenerator = MLKEMKeyPairGenerator()
    keyPairGenerator.init(new MLKEMKeyGenerationParameters(crypto.getSecureRandom(), domainParameters))
    return keyPairGenerator.generateKeyPair()
    }

    public func isServer(): Bool {
    return isServer
    }

}