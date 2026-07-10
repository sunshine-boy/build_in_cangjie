// ECDHKEKGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.kdf.ECDHKEKGenerator
// 模块: bouncycastle::crypto::agreement::kdf

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::DigestDerivationFunction
use bouncycastle::crypto::generators::KDF2BytesGenerator
use bouncycastle::crypto::params::KDFParameters
use bouncycastle::util::Exceptions
use bouncycastle::util::Pack
use std::io

class ECDHKEKGenerator {

    public func init(param: DerivationParameters) {
    let params: DHKDFParameters = (param as DHKDFParameters)
    this.algorithm = params.getAlgorithm()
    this.keySize = params.getKeySize()
    this.z = params.getZ()
    }

    public func getDigest(): Digest {
    return kdf.getDigest()
    }

    public func generateBytes(out: Array<Int8>, outOff: Int64, len: Int64): Int64 {
    if (outOff + len > out.size)        {
            throw new DataLengthException("output buffer too small") {
    }
    let keyInfo: AlgorithmIdentifier = AlgorithmIdentifier(algorithm, DERNull.INSTANCE)
    let suppPubInfo: ASN1OctetString = DEROctetString.withContents(Pack.intToBigEndian(keySize))
    // TODO org.bouncycastle.asn1.cms.ecc.ECCCMSSharedInfo exists, but is located in the 'util' jar.
    til' jar.
        // TODO Should the optional DHKDFParameters.getExtraInfo be used for ECCCMSSharedInfo.entityUInfo?
        ASN1Sequence eccCMSSharedInfo = new DERSequence(keyInfo, new DERTaggedObject(2, suppPubInfo));

        try
        {
            byte[] iv = eccCMSSharedInfo.getEncoded(ASN1Encoding.DER);

            kdf.init(new KDFParameters(z, iv));
        }
        catch (IOException e)
        {
            throw Exceptions.illegalArgumentException("unable to initialise kdf", e);
        }

        return kdf.generateBytes(out, outOff, len)
    }

}