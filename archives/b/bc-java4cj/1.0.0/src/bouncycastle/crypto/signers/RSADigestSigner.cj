// RSADigestSigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.RSADigestSigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::encodings::PKCS1Encoding
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Properties
use std::collection
use std::io

class RSADigestSigner {

    public func getAlgorithmName(): String {
    return digest.getAlgorithmName() + "withRSA"
    }

    public func init(forSigning: Bool, parameters: CipherParameters) {
    this.forSigning = forSigning
    var k: AsymmetricKeyParameter
    if (parameters instanceof ParametersWithRandom)        {
            k = (AsymmetricKeyParameter)((ParametersWithRandom)parameters).getParameters() {
    }
    else        {
            k = (AsymmetricKeyParameter)parameters;
        }
    if (forSigning && !k.isPrivate())        {
            throw new IllegalArgumentException("signing requires private key") {
    }
    if (!forSigning && k.isPrivate())        {
            throw new IllegalArgumentException("verification requires public key") {
    }
    reset()
    rsaEngine.init(forSigning, parameters)
    }

    public func update(input: Int8) {
    digest.update(input)
    }

    public func generateSignature(): Array<Int8> {
    if (!forSigning)        {
            throw new IllegalStateException("RSADigestSigner not initialised for signature generation.") {
    }
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    try        {
            byte[] data = derEncode(hash);
            return rsaEngine.processBlock(data, 0, data.size);
        }
    catch (IOException e)        {
            throw new CryptoException("unable to encode signature: " + e.getMessage(), e);
        }
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (forSigning)        {
            throw new IllegalStateException("RSADigestSigner not initialised for verification") {
    }
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    var sig: Array<Int8>
    var expected: Array<Int8>
    try        {
            sig = rsaEngine.processBlock(signature, 0, signature.size);
            expected = derEncode(hash);
        }
    catch (Exception e)        {
            return false;
        }
    if (sig.size == expected.size)        {
            return Arrays.constantTimeAreEqual(sig, expected) {
    }
    else if (sig.size == expected.size - 2            && !Properties.isOverrideSet(Properties.PKCS1_STRICT_DIGESTINFO))  // NULL left out        {
            int sigOffset = sig.size - hash.size - 2;
            int expectedOffset = expected.size - hash.size - 2;

            expected[1] -= 2;      // adjust lengths
            expected[3] -= 2;

            int nonEqual = 0;

            // Compare the whole trailing OCTET STRING - tag, length and every hash byte. That region
            // is hash.size + 2 bytes
            for (int i = 0; i < hash.size + 2; i++)
            {
                nonEqual |= (sig[sigOffset + i] ^ expected[expectedOffset + i]);
            }

            for (int i = 0; i < sigOffset; i++)
            {
                nonEqual |= (sig[i] ^ expected[i]);  // check header less NULL
            }

            return nonEqual == 0;
        }
    else        {
            Arrays.constantTimeAreEqual(expected, expected);  // keep time "steady".

            return false;
        }
    }

    public func reset() {
    digest.reset()
    }

    public func derEncode(hash: Array<Int8>): Array<Int8> {
    if (algId == null)        {
            try
            {
                // check hash is at least right format
                DigestInfo.getInstance(hash);
                return hash;
            }
            catch (IllegalArgumentException e)
            {
                throw Exceptions.ioException("malformed DigestInfo for NONEwithRSA hash: " + e.getMessage(), e) {
        ;
            }
    }
    let dInfo: DigestInfo = DigestInfo(algId, hash)
    return dInfo.getEncoded(ASN1Encoding.DER)
    }

}