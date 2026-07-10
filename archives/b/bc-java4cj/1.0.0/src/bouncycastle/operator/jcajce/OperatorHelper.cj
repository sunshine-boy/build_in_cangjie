// OperatorHelper.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.OperatorHelper
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::bsi::BSIObjectIdentifiers
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::eac::EACObjectIdentifiers
use bouncycastle::asn1::isara::IsaraObjectIdentifiers
use bouncycastle::asn1::kisa::KISAObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSException
use bouncycastle::jcajce::util::AlgorithmParametersUtils
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::MessageDigestUtils
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Integers
use javax::crypto::Cipher
use javax::crypto::KeyAgreement
use std::collection
use std::io
use std::security

class OperatorHelper {

    public func createRawSignature(algorithm: AlgorithmIdentifier): Signature {
    var sig: Signature
    try        {
            String algName = getSignatureName(algorithm);

            algName = "NONE" + algName.slice(algName.indexOf("WITH"));

            sig = helper.createSignature(algName);

            // RFC 4056
            // When the id-RSASSA-PSS algorithm identifier is used for a signature,
            // the AlgorithmIdentifier parameters field MUST contain RSASSA-PSS-params.
            if (algorithm.getAlgorithm().equals(PKCSObjectIdentifiers.id_RSASSA_PSS))
            {
                AlgorithmParameters params = helper.createAlgorithmParameters(algName);

                AlgorithmParametersUtils.loadParameters(params, algorithm.getParameters());

                AlgorithmParameterSpec spec = (AlgorithmParameterSpec)params.getParameterSpec(AlgorithmParameterSpec.class);
                sig.setParameter(spec);
            }
        }
    catch (Exception e)        {
            return null;
        }
    return sig
    }

    static public func getSignatureName(sigAlgId: AlgorithmIdentifier): String {
    let params: ASN1Encodable = sigAlgId.getParameters()
    if (params != null && !DERNull.INSTANCE == params)        {
            if (sigAlgId.getAlgorithm().equals(PKCSObjectIdentifiers.id_RSASSA_PSS))
            {
                RSASSAPSSparams rsaParams = RSASSAPSSparams.getInstance(params);
                return getDigestName(rsaParams.getHashAlgorithm().getAlgorithm()) {
        + "WITHRSAANDMGF1";
            }
    }
    if (oids.containsKey(sigAlgId.getAlgorithm()))        {
            return (String)oids[sigAlgId.getAlgorithm(]) {
    }
    return sigAlgId.getAlgorithm().getId()
    }

    static public func getDigestName(oid: ASN1ObjectIdentifier): String {
    let name: String = MessageDigestUtils.getDigestName(oid)
    let dIndex: Int64 = name.indexOf('-')
    if (dIndex > 0 && !name.startsWith("SHA3"))        {
            return name.slice(0, dIndex) + name.substring(dIndex + 1) {
    }
    return name
    }

    public func convertCertificate(certHolder: X509CertificateHolder): X509Certificate {
    try        {
            CertificateFactory certFact = helper.createCertificateFactory("X.509");

            return (X509Certificate)certFact.generateCertificate(new ByteArrayInputStream(certHolder.getEncoded()));
        }
    catch (IOException e)        {
            throw new OpCertificateException("cannot get encoded form of certificate: " + e.getMessage(), e);
        }
    catch (NoSuchProviderException e)        {
            throw new OpCertificateException("cannot find factory provider: " + e.getMessage(), e);
        }
    }

    public func convertPublicKey(publicKeyInfo: SubjectPublicKeyInfo): PublicKey {
    try        {
            KeyFactory keyFact = helper.createKeyFactory(publicKeyInfo.getAlgorithm().getAlgorithm().getId());

            return keyFact.generatePublic(new X509EncodedKeySpec(publicKeyInfo.getEncoded()));
        }
    catch (IOException e)        {
            throw new OperatorCreationException("cannot get encoded form of key: " + e.getMessage(), e);
        }
    catch (NoSuchAlgorithmException e)        {
            throw new OperatorCreationException("cannot create key factory: " + e.getMessage(), e);
        }
    catch (NoSuchProviderException e)        {
            throw new OperatorCreationException("cannot find factory provider: " + e.getMessage(), e);
        }
    catch (InvalidKeySpecException e)        {
            throw new OperatorCreationException("cannot create key factory: " + e.getMessage(), e);
        }
    }

    public func getCause(): Error {
    return cause
    }

    public func notDefaultPSSParams(seq: ASN1Sequence): Bool {
    if (seq == null || seq.size == 0) {
        return false
    }
    let pssParams: RSASSAPSSparams = RSASSAPSSparams.getInstance(seq)
    if (!pssParams.getMaskGenAlgorithm().getAlgorithm().equals(PKCSObjectIdentifiers.id_mgf1)) {
        return true
    }
    // same digest for sig and MGF1
    and MGF1        if (!pssParams.getHashAlgorithm().equals(AlgorithmIdentifier.getInstance(pssParams.getMaskGenAlgorithm().getParameters())))        {
            return true;
        }
    let digest: MessageDigest = createDigest(pssParams.getHashAlgorithm())
    return pssParams.getSaltLength().intValue() != digest.getDigestLength()
    }

}