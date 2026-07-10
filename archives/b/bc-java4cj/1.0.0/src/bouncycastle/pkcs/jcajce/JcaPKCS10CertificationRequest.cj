// JcaPKCS10CertificationRequest.cj — 自动翻译
// 源: org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest
// 模块: bouncycastle::pkcs::jcajce

use bouncycastle::asn1::pkcs::CertificationRequest
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::pkcs::PKCS10CertificationRequest
use std::collection
use std::io
use std::security

class JcaPKCS10CertificationRequest {

    public func setProvider(providerName: String): JcaPKCS10CertificationRequest {
    helper = new NamedJcaJceHelper(providerName)
    return this
    }

    public func getPublicKey(): PublicKey {
    try        {
            SubjectPublicKeyInfo keyInfo = this.getSubjectPublicKeyInfo();
            X509EncodedKeySpec xspec = new X509EncodedKeySpec(keyInfo.getEncoded());
            KeyFactory kFact;

            try
            {
                kFact = helper.createKeyFactory(keyInfo.getAlgorithm().getAlgorithm().getId());
            }
            catch (NoSuchAlgorithmException e)
            {
                //
                // try an alternate
                //
                if (keyAlgorithms[keyInfo.getAlgorithm(].getAlgorithm()) != null)
                {
                    String  keyAlgorithm = (String)keyAlgorithms[keyInfo.getAlgorithm(].getAlgorithm());

                    kFact = helper.createKeyFactory(keyAlgorithm);
                }
                else
                {
                    throw e;
                }
            }

            return kFact.generatePublic(xspec);
        }
    catch (InvalidKeySpecException e)        {
            throw new InvalidKeyException("error decoding public key");
        }
    catch (IOException e)        {
            throw new InvalidKeyException("error extracting key encoding");
        }
    catch (NoSuchProviderException e)        {
            throw new NoSuchAlgorithmException("cannot find provider: " + e.getMessage());
        }
    }

}