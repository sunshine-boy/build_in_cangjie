// PKCS12Util.cj — 自动翻译
// 源: org.bouncycastle.pkcs.util.PKCS12Util
// 模块: bouncycastle::pkcs::util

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
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PBMAC1Params
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::Pfx
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::generators::PKCS5S2ParametersGenerator
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Exceptions
use bouncycastle::util::Properties
use bouncycastle::util::Strings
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
            return calculatePBMAC1(macAlgID, password, data) {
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

    static public func calculatePBMAC1(macAlgID: AlgorithmIdentifier, password: Array<Rune>, data: Array<Int8>): Array<Int8> {
    let pbmac1Params: PBMAC1Params = PBMAC1Params.getInstance(macAlgID.getParameters())
    if (pbmac1Params == null)        {
            throw new IOException("If the DigestAlgorithmIdentifier is id-PBMAC1, then the parameters field must contain valid PBMAC1-params parameters.") {
    }
    if (!PKCSObjectIdentifiers.id_PBKDF2 == pbmac1Params.getKeyDerivationFunc(.getAlgorithm()))        {
            throw new IOException("Unsupported PBMAC1 key derivation function: " + pbmac1Params.getKeyDerivationFunc().getAlgorithm()) {
    }
    let pbkdf2Params: PBKDF2Params = PBKDF2Params.getInstance(pbmac1Params.getKeyDerivationFunc().getParameters())
    if (pbkdf2Params.getKeyLength() == null)        {
            throw new IOException("Key length must be present when using PBMAC1.") {
    }
    let hMac: HMac = new HMac(getPrf(pbmac1Params.getMessageAuthScheme().getAlgorithm()))
    let generator: PBEParametersGenerator = new PKCS5S2ParametersGenerator(getPrf(pbkdf2Params.getPrf().getAlgorithm()))
    generator.init(            Strings.toUTF8ByteArray(password),            pbkdf2Params.getSalt(),            validateIterationCount(pbkdf2Params.getIterationCount()))
    let key: CipherParameters = generator.generateDerivedParameters(BigIntegers.intValueExact(pbkdf2Params.getKeyLength()) * 8)
    Arrays.clear(generator.getPassword())
    hMac.init(key)
    hMac.update(data, 0, data.size)
    let res: Array<Int8> = Array<Int8>(hMac.getMacSize())
    hMac.doFinal(res, 0)
    return res
    }

    static public func getPrf(prfId: ASN1ObjectIdentifier): Digest {
    if (PKCSObjectIdentifiers.id_hmacWithSHA256 == prfId)        {
            return new SHA256Digest() {
    }
    if (PKCSObjectIdentifiers.id_hmacWithSHA512 == prfId)        {
            return new SHA512Digest() {
    }
    throw Error("unknown prf id " + prfId)
    }

}