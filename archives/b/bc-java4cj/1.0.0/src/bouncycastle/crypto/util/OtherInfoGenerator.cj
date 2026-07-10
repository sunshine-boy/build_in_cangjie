// OtherInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.OtherInfoGenerator
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::KEMParameters
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::generators::MLKEMKeyPairGenerator
use bouncycastle::crypto::kems::MLKEMExtractor
use bouncycastle::crypto::kems::MLKEMGenerator
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::MLKEMKeyGenerationParameters
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use std::io
use std::security

class OtherInfoGenerator {

    public func withSuppPubInfo(suppPubInfo: Array<Int8>): OtherInfoGenerator {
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