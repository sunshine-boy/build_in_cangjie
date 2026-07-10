// KeyUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.KeyUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::util::PrivateKeyInfoFactory
use bouncycastle::crypto::util::SubjectPublicKeyInfoFactory

class KeyUtil {

    static public func getEncodedSubjectPublicKeyInfo(algId: AlgorithmIdentifier, keyData: ASN1Encodable): Array<Int8> {
    try        {
            return getEncodedSubjectPublicKeyInfo(new SubjectPublicKeyInfo(algId, keyData));
        }
    catch (Exception e)        {
            return null;
        }
    }

    static public func getEncodedPrivateKeyInfo(algId: AlgorithmIdentifier, privKey: ASN1Encodable): Array<Int8> {
    try         {
             PrivateKeyInfo info = new PrivateKeyInfo(algId, privKey.toASN1Primitive());

             return getEncodedPrivateKeyInfo(info);
         }
    catch (Exception e)         {
             return null;
         }
    }

}