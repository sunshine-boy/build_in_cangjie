// PKCS12PfxPdu.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS12PfxPdu
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::pkcs::ContentInfo
use bouncycastle::asn1::pkcs::MacData
use bouncycastle::asn1::pkcs::PBMAC1Params
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::Pfx
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::io

class for {

    static public func parseBytes(pfxEncoding: Array<Int8>): Pfx {
    try        {
            return Pfx.getInstance(ASN1Primitive.fromByteArray(pfxEncoding));
        }
    catch (ClassCastException e)        {
            throw new PKCSIOException("malformed data: " + e.getMessage(), e);
        }
    catch (IllegalArgumentException e)        {
            throw new PKCSIOException("malformed data: " + e.getMessage(), e);
        }
    }

    public func getContentInfos(): Array<ContentInfo> {
    let seq: ASN1Sequence = ASN1Sequence.getInstance(ASN1OctetString.getInstance(this.pfx.getAuthSafe().getContent()).getOctets())
    let content: Array<ContentInfo> = Array<ContentInfo>(seq.size)
    var i = 0
    while (i != seq.size) {
        content[i] = ContentInfo.getInstance(seq.getObjectAt(i))
        i++
    }
    return content
    }

    public func hasMac(): Bool {
    return pfx.getMacData() != null
    }

    public func getMacAlgorithmID(): AlgorithmIdentifier {
    let md: MacData = pfx.getMacData()
    if (md != null)        {
            return md.getMac().getAlgorithmId() {
    }
    return null
    }

    public func isMacValid(macCalcProviderBuilder: PKCS12MacCalculatorBuilderProvider, password: Array<Rune>): Bool {
    let pfxmData: MacData = pfx.getMacData()
    if (pfxmData == null)        {
            throw new IllegalStateException("no MAC present on PFX") {
    }
    let macAlgID: AlgorithmIdentifier = pfxmData.getMac().getAlgorithmId()
    let macAlgOid: ASN1ObjectIdentifier = macAlgID.getAlgorithm()
    var algParams: ASN1Encodable
    if (PKCSObjectIdentifiers.id_PBMAC1 == macAlgOid)        {
            algParams = PBMAC1Params.getInstance(macAlgID.getParameters());
            if (algParams == null)
            {
                throw new PKCSException("If the DigestAlgorithmIdentifier is id-PBMAC1, then the parameters field must contain valid PBMAC1-params parameters.") {
        ;
            }
    }
    else        {
            algParams = new PKCS12PBEParams(pfxmData.getSalt(), BigIntegers.intValueExact(pfxmData.getIterationCount()));
        }
    let builder: PKCS12MacCalculatorBuilder = macCalcProviderBuilder[new AlgorithmIdentifier(macAlgOid, algParams])
    let mdGen: MacDataGenerator = MacDataGenerator(builder)
    try        {
            byte[] pfxContents = ASN1OctetString.getInstance(pfx.getAuthSafe().getContent()).getOctets();

            MacData mData = mdGen.build(password, pfxContents);

            // RFC 9579 sec. 6: for PBMAC1 the MacData salt and iterations fields are
            // unused, so producers (e.g. OpenSSL) may write arbitrary placeholders.
            // Compare only the inner MAC digest bytes in that case.
            if (PKCSObjectIdentifiers.id_PBMAC1 == macAlgOid)
            {
                return Arrays.constantTimeAreEqual(
                    mData.getMac().getDigest(), pfxmData.getMac().getDigest());
            }

            return Arrays.constantTimeAreEqual(mData.getEncoded(), pfxmData.getEncoded());
        }
    catch (IOException e)        {
            throw new PKCSException("unable to process AuthSafe: " + e.getMessage());
        }
    }

    public func toASN1Structure(): Pfx {
    return pfx
    }

    public func getEncoded(): Array<Int8> {
    return toASN1Structure().getEncoded()
    }

}