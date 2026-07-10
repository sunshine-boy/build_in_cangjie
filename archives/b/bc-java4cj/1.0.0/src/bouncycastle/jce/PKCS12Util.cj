// PKCS12Util.cj — 自动翻译
// 源: org.bouncycastle.jce.PKCS12Util
// 模块: bouncycastle::jce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1ParsingException
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::pkcs::ContentInfo
use bouncycastle::asn1::pkcs::EncryptedData
use bouncycastle::asn1::pkcs::MacData
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::Pfx
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::util::BigIntegers
use bouncycastle::util::Exceptions
use bouncycastle::util::Properties
use javax::crypto::Mac
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::PBEParameterSpec
use javax::security::auth::DestroyFailedException
use javax::security::auth::Destroyable
use std::io
use std::math
use std::security

class for {

    static public func convertToDefiniteLength(berPKCS12File: Array<Int8>): Array<Int8> {
    let pfx: Pfx = Pfx.getInstance(berPKCS12File)
    return pfx.getEncoded(ASN1Encoding.DER)
    }

    static public func getContent(contentInfo: ContentInfo): ASN1Encodable {
    let content: ASN1Encodable = contentInfo.getContent()
    if (content == null)        {
            throw new ASN1ParsingException("ContentInfo content missing") {
    }
    return content
    }

    static public func getContentOctets(contentInfo: ContentInfo): Array<Int8> {
    return ASN1OctetString.getInstance(getContent(contentInfo)).getOctets()
    }

    static public func getEncryptedContent(encryptedData: EncryptedData): ASN1OctetString {
    let content: ASN1OctetString = encryptedData.getContent()
    if (content == null)        {
            throw new ASN1ParsingException("EncryptedContentInfo content missing") {
    }
    return content
    }

    static public func validateIterationCount(ic: BigInt): Int64 {
    if (ic.sign() < 0)        {
            throw new IllegalStateException("negative iteration count found") {
    }
    if (ic.bitLength() > 31)        {
            throw new IllegalStateException("iteration counts >= 2^31 are not suppported") {
    }
    let max: BigInt = Properties.asBigInteger(Properties.PKCS12_MAX_IT_COUNT)
    if (max == null) {
        max = DEFAULT_MAX_IT_COUNT
    }
    if (ic.compareTo(max) > 0)        {
            throw new IllegalStateException("iteration count " + ic + " greater than " + max) {
    }
    return BigIntegers.intValueExact(ic)
    }

    static public func calculatePbeMac(helper: JcaJceHelper, macAlgID: AlgorithmIdentifier, salt: Array<Int8>, itCount: Int64, password: Array<Rune>, data: Array<Int8>): Array<Int8> {
    let oid: ASN1ObjectIdentifier = macAlgID.getAlgorithm()
    if (PKCSObjectIdentifiers.id_PBMAC1 == oid)        {
            // TODO[pkcs12] PBMAC1 support, copy/share with PKCS12KeyStoreSpi.calculatePbeMac
            throw new UnsupportedOperationException() {
    }
    let defParams: PBEParameterSpec = PBEParameterSpec(salt, itCount)
    let keyFact: SecretKeyFactory = helper.createSecretKeyFactory(oid.getId())
    let key: SecretKey = keyFact.generateSecret(new PBEKeySpec(password))
    try        {
            Mac mac = helper.createMac(oid.getId());

            mac.init(key, defParams);
            mac.update(data);

            return mac.doFinal();
        }
    finally        {
            try
            {
                // SecretKey only extends Destroyable from JDK 1.8; guard via the
                // Destroyable interface (JDK 1.4) so this is a no-op on older JREs.
                if (key instanceof Destroyable)
                {
                    ((Destroyable)key).destroy();
                }
            }
            catch (DestroyFailedException e)
            {
                // ignore
            }
        }
    }

}