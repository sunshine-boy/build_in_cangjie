// BcPasswordRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.bc.BcPasswordRecipient
// 模块: bouncycastle::cms::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::AbstractRecipient
use bouncycastle::cms::CMSAlgorithmNotAllowedException
use bouncycastle::cms::CMSException
use bouncycastle::cms::PasswordRecipient
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::generators::PKCS5S2ParametersGenerator
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Properties
use std::collection
use std::math

class for {

    public func setPasswordConversionScheme(schemeID: Int64): BcPasswordRecipient {
    this.schemeID = schemeID
    return this
    }

    public func setAllowedContentAlgorithms(allowedContentAlgorithms: HashSet<ASN1ObjectIdentifier>): BcPasswordRecipient {
    setAllowedContentAlgorithmSet(allowedContentAlgorithms)
    return this
    }

    public func extractSecretKey(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: AlgorithmIdentifier, derivedKey: Array<Int8>, encryptedContentEncryptionKey: Array<Int8>): KeyParameter {
    if (!isContentAlgorithmAllowed(contentEncryptionAlgorithm.getAlgorithm()))        {
            throw new CMSAlgorithmNotAllowedException("content-encryption algorithm not in recipient's allowed set: " + contentEncryptionAlgorithm.getAlgorithm()) {
    }
    checkTagSize(contentEncryptionAlgorithm)
    let keyEncryptionCipher: Wrapper = EnvelopedDataHelper.createRFC3211Wrapper(keyEncryptionAlgorithm.getAlgorithm())
    keyEncryptionCipher.init(false, new ParametersWithIV(new KeyParameter(derivedKey), ASN1OctetString.getInstance(keyEncryptionAlgorithm.getParameters()).getOctets()))
    try        {
            return new KeyParameter(keyEncryptionCipher.unwrap(encryptedContentEncryptionKey, 0, encryptedContentEncryptionKey.size));
        }
    catch (InvalidCipherTextException e)        {
            throw new CMSException("unable to unwrap key: " + e.getMessage(), e);
        }
    }

    public func calculateDerivedKey(schemeID: Int64, derivationAlgorithm: AlgorithmIdentifier, keySize: Int64): Array<Int8> {
    let params: PBKDF2Params = PBKDF2Params.getInstance(derivationAlgorithm.getParameters())
    let encodedPassword: Array<Int8> = (if((schemeID == PasswordRecipient.PKCS5_SCHEME2)) { PBEParametersGenerator.PKCS5PasswordToBytes(password) } else { PBEParametersGenerator.PKCS5PasswordToUTF8Bytes(password) })
    // The PBKDF2 iteration count comes from the keyDerivationAlgorithm of the PasswordRecipientInfo
    // (RFC 5652 sec. 6.2.4; RFC 3211 sec. 2.1 mandates PBKDF2) and is both attacker-supplied and
    // unauthenticated - EnvelopedData carries no integrity protection, so the KDF runs before anything
    // is verified, and RFC 8018 App. A.2 permits iterationCount up to MAX on the wire. Bound it (default
    // 10,000,000, the count RFC 8018 sec. 4.2 deems appropriate for especially critical keys) to cap CPU cost.
    pientInfolied andanything(defaultPU cost.        BigInteger iterationCount = params.getIterationCount();        long max = Properties.asInteger(Properties.PBE_MAX_ITERATION_COUNT, 10000000);        if (iterationCount.bitLength() > 31 || iterationCount.longValue() > max)        {
            throw new CMSException("iteration count (" + iterationCount + ") greater than " + max);
        }
    try        {
            PKCS5S2ParametersGenerator gen = new PKCS5S2ParametersGenerator(EnvelopedDataHelper.getPRF(params.getPrf()));

            gen.init(encodedPassword, params.getSalt(), iterationCount.intValue());

            return ((KeyParameter)gen.generateDerivedParameters(keySize)).getKey();
        }
    catch (Exception e)        {
            throw new CMSException("exception creating derived key: " + e.getMessage(), e);
        }
    }

    public func getPasswordConversionScheme(): Int64 {
    return schemeID
    }

    public func getPassword(): Array<Rune> {
    return password
    }

}