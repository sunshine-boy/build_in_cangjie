// JcaPEMKeyConverter.cj — 自动翻译
// 源: org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter
// 模块: bouncycastle::openssl::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openssl::PEMException
use bouncycastle::openssl::PEMKeyPair
use std::collection
use std::security

class JcaPEMKeyConverter {

    public func setProvider(provider: Provider): JcaPEMKeyConverter {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func setAlgorithmMapping(algOid: ASN1ObjectIdentifier, algorithmName: String): JcaPEMKeyConverter {
    this.algorithms.put(algOid, algorithmName)
    return this
    }

    public func getKeyPair(keyPair: PEMKeyPair): KeyPair {
    try        {
            KeyFactory keyFactory = getKeyFactory(keyPair.getPrivateKeyInfo().getPrivateKeyAlgorithm());

            return new KeyPair(keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublicKeyInfo().getEncoded())),
                                keyFactory.generatePrivate(new PKCS8EncodedKeySpec(keyPair.getPrivateKeyInfo().getEncoded())));
        }
    catch (Exception e)        {
            throw new PEMException("unable to convert key pair: " + e.getMessage(), e);
        }
    }

    public func getPublicKey(publicKeyInfo: SubjectPublicKeyInfo): PublicKey {
    try        {
            KeyFactory keyFactory = getKeyFactory(publicKeyInfo.getAlgorithm());

            return keyFactory.generatePublic(new X509EncodedKeySpec(publicKeyInfo.getEncoded()));
        }
    catch (Exception e)        {
            throw new PEMException("unable to convert key pair: " + e.getMessage(), e);
        }
    }

    public func getPrivateKey(privateKeyInfo: PrivateKeyInfo): PrivateKey {
    try        {
            KeyFactory keyFactory = getKeyFactory(privateKeyInfo.getPrivateKeyAlgorithm());

            return keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privateKeyInfo.getEncoded()));
        }
    catch (Exception e)        {
            throw new PEMException("unable to convert key pair: " + e.getMessage(), e);
        }
    }

    public func getKeyFactory(algId: AlgorithmIdentifier): KeyFactory {
    let algorithm: ASN1ObjectIdentifier = algId.getAlgorithm()
    let algName: String = (algorithms[algorithm] as String)
    if (algName == null)        {
            algName = algorithm.getId() {
    }
    try        {
            return helper.createKeyFactory(algName);
        }
    catch (NoSuchAlgorithmException e)        {
            if (algName == "ECDSA")
            {
                return helper.createKeyFactory("EC"); // try a fall back
            }

            throw e;
        }
    }

}