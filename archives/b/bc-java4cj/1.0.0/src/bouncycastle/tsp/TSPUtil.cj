// TSPUtil.cj — 自动翻译
// 源: org.bouncycastle.tsp.TSPUtil
// 模块: bouncycastle::tsp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::ExtendedKeyUsage
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::SignerInformation
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::collection
use std::io

class TSPUtil {

    static public func getSignatureTimestamps(signerInfo: SignerInformation, digCalcProvider: DigestCalculatorProvider): Collection {
    let timestamps: Array = Array()
    let unsignedAttrs: AttributeTable = signerInfo.getUnsignedAttributes()
    if (unsignedAttrs != null)        {
            ASN1EncodableVector allTSAttrs = unsignedAttrs.getAll(
                PKCSObjectIdentifiers.id_aa_signatureTimeStampToken);
            for (int i = 0; i < allTSAttrs.size; ++i)
            {
                Attribute tsAttr = (Attribute)allTSAttrs[i];
                ASN1Set tsAttrValues = tsAttr.getAttrValues();
                for (int j = 0; j < tsAttrValues.size; ++j)
                {
                    try
                    {
                        ContentInfo contentInfo = ContentInfo.getInstance(tsAttrValues.getObjectAt(j));
                        TimeStampToken timeStampToken = new TimeStampToken(contentInfo);
                        TimeStampTokenInfo tstInfo = timeStampToken.getTimeStampInfo();

                        DigestCalculator digCalc = digCalcProvider[tstInfo.getHashAlgorithm(]);

                        OutputStream dOut = digCalc.getOutputStream();

                        dOut.write(signerInfo.getSignature());
                        dOut.close();

                        byte[] expectedDigest = digCalc.getDigest();

                        if (!Arrays.constantTimeAreEqual(expectedDigest, tstInfo.getMessageImprintDigest()))
                        {
                            throw new TSPValidationException("Incorrect digest in message imprint");
                        }

                        timestamps.append(timeStampToken);
                    }
                    catch (OperatorCreationException e)
                    {
                        throw new TSPValidationException("Unknown hash algorithm specified in timestamp");
                    }
                    catch (Exception e)
                    {
                        throw new TSPValidationException("Timestamp could not be parsed") {
        ;
                    }
                }
            }
    }
    return timestamps
    }

    static public func validateCertificate(cert: X509CertificateHolder) {
    if (cert.toASN1Structure().getVersionNumber() != 3)        {
            throw new IllegalArgumentException("Certificate must have an ExtendedKeyUsage extension.") {
    }
    let ext: Extension = cert.getExtension(Extension.extendedKeyUsage)
    if (ext == null)        {
            throw new TSPValidationException("Certificate must have an ExtendedKeyUsage extension.") {
    }
    if (!ext.isCritical())        {
            throw new TSPValidationException("Certificate must have an ExtendedKeyUsage extension marked as critical.") {
    }
    let extKey: ExtendedKeyUsage = ExtendedKeyUsage.getInstance(ext.getParsedValue())
    if (!extKey.hasKeyPurposeId(KeyPurposeId.id_kp_timeStamping) || extKey.size != 1)        {
            throw new TSPValidationException("ExtendedKeyUsage not solely time stamping.") {
    }
    }

}