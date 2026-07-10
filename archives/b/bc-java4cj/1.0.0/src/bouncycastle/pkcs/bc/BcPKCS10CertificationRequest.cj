// BcPKCS10CertificationRequest.cj — 自动翻译
// 源: org.bouncycastle.pkcs.bc.BcPKCS10CertificationRequest
// 模块: bouncycastle::pkcs::bc

use bouncycastle::asn1::pkcs::CertificationRequest
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::util::PublicKeyFactory
use bouncycastle::pkcs::PKCS10CertificationRequest
use bouncycastle::pkcs::PKCSException
use std::io

class BcPKCS10CertificationRequest {

    public func getPublicKey(): AsymmetricKeyParameter {
    try        {
            return PublicKeyFactory.createKey(this.getSubjectPublicKeyInfo());
        }
    catch (IOException e)        {
            throw new PKCSException("error extracting key encoding: " + e.getMessage(), e);
        }
    }

}