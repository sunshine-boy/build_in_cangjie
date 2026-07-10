// PQCOtherInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.util.PQCOtherInfoGenerator
// 模块: bouncycastle::pqc::crypto::util

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::util::DEROtherInfo
use bouncycastle::pqc::crypto::KEMParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMExtractor
use bouncycastle::pqc::crypto::mlkem::MLKEMGenerator
use bouncycastle::pqc::crypto::mlkem::MLKEMKeyGenerationParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMKeyPairGenerator
use bouncycastle::pqc::crypto::mlkem::MLKEMParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMPrivateKeyParameters
use bouncycastle::pqc::crypto::ntru::NTRUKEMExtractor
use bouncycastle::pqc::crypto::ntru::NTRUKEMGenerator
use bouncycastle::pqc::crypto::ntru::NTRUKeyGenerationParameters
use bouncycastle::pqc::crypto::ntru::NTRUKeyPairGenerator
use bouncycastle::pqc::crypto::ntru::NTRUParameters
use bouncycastle::pqc::crypto::ntru::NTRUPrivateKeyParameters
use std::io
use std::security

class PQCOtherInfoGenerator {

    public func withSuppPubInfo(suppPubInfo: Array<Int8>): PQCOtherInfoGenerator {
    this.otherInfoBuilder.withSuppPubInfo(suppPubInfo)
    return this
    }

    public func getSuppPrivInfoPartA(): Array<Int8> {
    return getEncoded(aKp.getPublic())
    }

    public func generate(suppPrivInfoPartB: Array<Int8>): DEROtherInfo {
    this.otherInfoBuilder.withSuppPrivInfo(encSE.extractSecret(suppPrivInfoPartB))
    return otherInfoBuilder.build()
    }

    public func getSuppPrivInfoPartB(suppPrivInfoPartA: Array<Int8>): Array<Int8> {
    used = false
    try            {
                SecretWithEncapsulation bEp = encSG.generateEncapsulated(getPublicKey(suppPrivInfoPartA));

                this.otherInfoBuilder.withSuppPrivInfo(bEp.getSecret());

                return bEp.getEncapsulation();
            }
    catch (IOException e)            {
                throw new IllegalArgumentException("cannot decode public key");
            }
    }

    static public func getEncoded(pubKey: AsymmetricKeyParameter): Array<Int8> {
    try        {
            return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pubKey).getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    static public func getPublicKey(enc: Array<Int8>): AsymmetricKeyParameter {
    return PublicKeyFactory.createKey(enc)
    }

}