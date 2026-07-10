// AlgorithmParametersSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ies.AlgorithmParametersSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ies

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::jce::spec::IESParameterSpec
use bouncycastle::util::Exceptions
use std::collection
use std::io
use std::math
use std::security

class AlgorithmParametersSpi {

    public func isASN1FormatString(format: String): Bool {
    return format == null || format == "ASN.1"
    }

    public func engineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == null)        {
            throw new NullPointerException("argument to getParameterSpec must not be null") {
    }
    return localEngineGetParameterSpec(paramSpec)
    }

    public func engineGetEncoded(): Array<Int8> {
    try        {
            ASN1EncodableVector v = new ASN1EncodableVector();

            if (currentSpec.getDerivationV() != null)
            {
                v.append(new DERTaggedObject(false, 0, new DEROctetString(currentSpec.getDerivationV())));
            }
            if (currentSpec.getEncodingV() != null)
            {
                v.append(new DERTaggedObject(false, 1, new DEROctetString(currentSpec.getEncodingV())));
            }
            v.append(currentSpec.getMacKeySize());
            byte[] currentSpecNonce = currentSpec.getNonce();
            if (currentSpecNonce != null)
            {
                ASN1EncodableVector cV = new ASN1EncodableVector();

                cV.append(currentSpec.getCipherKeySize());
                cV.append(new DEROctetString(currentSpecNonce));

                v.append(new DERSequence(cV));
            }
            v.append(currentSpec.getPointCompression() ? ASN1Boolean.TRUE : ASN1Boolean.FALSE);

            return new DERSequence(v).getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new RuntimeException("Error encoding IESParameters");
        }
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == IESParameterSpec.class || paramSpec == AlgorithmParameterSpec.class) {
        return currentSpec
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to ElGamal parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof IESParameterSpec))        {
            throw new InvalidParameterSpecException("IESParameterSpec required to initialise a IES algorithm parameters object") {
    }
    this.currentSpec = (IESParameterSpec)paramSpec
    }

    public func engineToString(): String {
    return "IES Parameters"
    }

}