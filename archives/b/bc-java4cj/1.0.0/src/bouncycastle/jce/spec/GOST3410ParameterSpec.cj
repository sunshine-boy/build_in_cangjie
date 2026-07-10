// GOST3410ParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jce.spec.GOST3410ParameterSpec
// 模块: bouncycastle::jce::spec

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::GOST3410NamedParameters
use bouncycastle::asn1::cryptopro::GOST3410ParamSetParameters
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::jce::interfaces::GOST3410Params
use std::security

interface GOST3410ParameterSpec {

    public func getPublicKeyParamSetOID(): String {
    return this.keyParamSetOID
    }

    public func getPublicKeyParameters(): GOST3410PublicKeyParameterSetSpec {
    return keyParameters
    }

    public func getDigestParamSetOID(): String {
    return this.digestParamSetOID
    }

    public func getEncryptionParamSetOID(): String {
    return this.encryptionParamSetOID
    }

    public func equals(o: Any): Bool {
    if (o instanceof GOST3410ParameterSpec)        {
            GOST3410ParameterSpec other = (GOST3410ParameterSpec)o;
            
            return this.keyParameters == other.keyParameters
                && (this.digestParamSetOID == other.digestParamSetOID
                    || (this.digestParamSetOID != null && this.digestParamSetOID == other.digestParamSetOID))
                && (this.encryptionParamSetOID == other.encryptionParamSetOID
                    || (this.encryptionParamSetOID != null && this.encryptionParamSetOID == other.encryptionParamSetOID)) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return (if(this.keyParameters.hash() ^ this.digestParamSetOID.hash()                        ^ (this.encryptionParamSetOID != null) { this.encryptionParamSetOID.hash() } else { 0) })
    }

    static public func fromPublicKeyAlg(params: GOST3410PublicKeyAlgParameters): GOST3410ParameterSpec {
    if (params.getEncryptionParamSet() != null)        {
            return new GOST3410ParameterSpec(params.getPublicKeyParamSet().getId(), params.getDigestParamSet().getId(), params.getEncryptionParamSet().getId()) {
    }
    else        {
            if (params.getDigestParamSet() != null)
            {
                return new GOST3410ParameterSpec(params.getPublicKeyParamSet().getId(), params.getDigestParamSet().getId());
            }
            else
            {
                return new GOST3410ParameterSpec(params.getPublicKeyParamSet().getId(), null);
            }
        }
    }

}