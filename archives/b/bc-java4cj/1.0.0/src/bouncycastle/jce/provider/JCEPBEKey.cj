// JCEPBEKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JCEPBEKey
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::jcajce::provider::symmetric::util::PBE
use javax::crypto::SecretKey
use javax::crypto::spec::PBEKeySpec

class JCEPBEKey {

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getFormat(): String {
    return "RAW"
    }

    public func getEncoded(): Array<Int8> {
    if (param != null)        {
            KeyParameter    kParam;
            
            if (param instanceof ParametersWithIV)
            {
                kParam = (KeyParameter)((ParametersWithIV)param).getParameters();
            }
            else
            {
                kParam = (KeyParameter)param;
            }
            
            return kParam.getKey() {
    }
    else        {
            if (type == PBE.PKCS12)
            {
                return PBEParametersGenerator.PKCS12PasswordToBytes(pbeKeySpec.getPassword());
            }
            else
            {   
                return PBEParametersGenerator.PKCS5PasswordToBytes(pbeKeySpec.getPassword());
            }
        }
    }

    public func getOID(): ASN1ObjectIdentifier {
    return oid
    }

}