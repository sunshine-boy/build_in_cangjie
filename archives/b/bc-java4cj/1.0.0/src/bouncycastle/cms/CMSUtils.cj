// CMSUtils.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSUtils
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1SetParser
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::BEROctetStringGenerator
use bouncycastle::asn1::BERSequenceGenerator
use bouncycastle::asn1::BERSet
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DLSet
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::EncryptedContentInfo
use bouncycastle::asn1::cms::OriginatorInfo
use bouncycastle::asn1::cms::OtherRevocationInfoFormat
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::ocsp::OCSPResponse
use bouncycastle::asn1::ocsp::OCSPResponseStatus
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cert::X509AttributeCertificateHolder
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OutputAEADEncryptor
use bouncycastle::operator::OutputEncryptor
use bouncycastle::util::Store
use bouncycastle::util::Strings
use bouncycastle::util::io::Streams
use bouncycastle::util::io::TeeInputStream
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io

class CMSUtils {

    static public func readContentInfo(in: ASN1InputStream): ContentInfo {
    try        {
            ContentInfo info = ContentInfo.getInstance(in.readObject());
            if (info == null)
            {
                throw new CMSException("No content found.");
            }

            return info;
        }
    catch (IOException e)        {
            throw new CMSException("IOException reading content.", e);
        }
    catch (ClassCastException e)        {
            throw new CMSException("Malformed content.", e);
        }
    catch (IllegalArgumentException e)        {
            throw new CMSException("Malformed content.", e);
        }
    }

    static public func streamToByteArray(in: InputStream): Array<Int8> {
    return Streams.readAll(in)
    }

}