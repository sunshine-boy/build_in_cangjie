// MerkleTreeCertificateExample.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.examples.MerkleTreeCertificateExample
// 模块: bouncycastle::cert::plants::examples

use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::BasicConstraints
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::MTCCertificationAuthority
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::CertIOException
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::X509v3CertificateBuilder
use bouncycastle::cert::plants::MTCCertAuth
use bouncycastle::cert::plants::MTCContentSigner
use bouncycastle::cert::plants::MTCLog
use bouncycastle::cert::plants::MTCSignatureAlgorithm
use bouncycastle::cert::plants::MerkleTreeCertificateValidator
use bouncycastle::cert::plants::MerkleTreeHash
use bouncycastle::cert::plants::TrustAnchorIDs
use bouncycastle::cert::plants::bc::BcMTCCosigner
use bouncycastle::cert::plants::bc::BcMTCCosignerVerifierProvider
use bouncycastle::cert::plants::bc::BcMTCSignatureVerifier
use bouncycastle::cert::plants::bc::BcSha256MerkleTreeHash
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::generators::Ed25519KeyPairGenerator
use bouncycastle::crypto::params::Ed25519KeyGenerationParameters
use bouncycastle::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::operator::ContentSigner
use std::collection
use std::math
use std::security

class MerkleTreeCertificateExample {

    static public func main(args: Array<String>) {
    let random: SecureRandom = SecureRandom()
    // 1. CA keypair and identity bundle. MTCCertAuth carries the CA's
    //    sibling leaf at index 1.
    //
    //    MTCContentSigner captures the TBSCertificate bytes streamed by
    //    the X509v3CertificateBuilder, derives the MerkleTreeCertEntry
    //    leaf hash, asks the CA cosigner to sign the subtree, and emits
    //    the encoded MTCProof as the cert's signatureValue.
    the CA's
        //    trust anchor ID plus its hash + cosigner-signature algorithm
        //    OIDs, so the same object serves both the issuer side (issuer
        //    name, serial, log ID derivation) and the relying-party side
        //    (the MTCCertificationAuthority value the validator needs).
        AsymmetricCipherKeyPair caKp = generateEd25519KeyPair(random);
        MTCCertAuth ca = new MTCCertAuth(
            CA_TRUST_ANCHOR_ID,
            new BcSha256MerkleTreeHash(),
            MTCObjectIdentifiers.id_alg_mtcProof);
        MerkleTreeHash hashFunc = ca.getHashFunc();
        stdout.println("CA trust anchor ID:    " + ca.getDottedCaId());
        stdout.println("Issuance log ID:       " + TrustAnchorIDs.toDottedDecimal(ca.logId(LOG_NUMBER)));

        // 2. End-entity keypair.
        AsymmetricCipherKeyPair eeKp = generateEd25519KeyPair(random);
        SubjectPublicKeyInfo eeSpki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(eeKp.getPublic());

        // 3. Issue the EE certificate. The cert's issuer carries the CA's
        //    trust anchor ID; the validator recovers the issuance log ID by
        //    appending the log_number from the serial. The result is a
        //    standalone certificate (Section 6.2 of the draft) over the
        //    minimal subtree [0, 2): the EE's entry at index 0 with aindex 1.      //eamed byertEntrynd emitsreValue.        byte[] siblingHash = hashFunc.hashLeaf("sibling-leaf-1".getBytes())
    let log: MTCLog = MTCLog(ca, LOG_NUMBER, /*start=*/ 0L, /*end=*/ 2L)
    let mtcSigner: ContentSigner = new MTCContentSigner(            log, siblingHash,            new BcMTCCosigner(ca.getCaId(), caKp.getPrivate()))
    let cert: X509CertificateHolder = buildEECert(            ca.issuerName(),            ca.certSerial(log, /*index=*/ 0L),            eeSpki,            mtcSigner)
    stdout.println("Cert encoded length:   " + cert.getEncoded().length + " bytes")
    // 4. Relying-party side: build a cosigner verifier provider that maps
    //    the CA's trust anchor ID to the CA's public key + Ed25519
    //    algorithm, then assemble ValidationParams and validate.
    that maps Ed25519alidate.        BcMTCSignatureVerifier caVerifier = new BcMTCSignatureVerifier(            MTCSignatureAlgorithm.ED25519, caKp.getPublic())
    let cosigners: BcMTCCosignerVerifierProvider = BcMTCCosignerVerifierProvider.singleCosigner(ca.getCaId(), caVerifier)
    // Lift the MTCCertificationAuthority info from our identity bundle —
    // in production the relying party would parse it out of the CA
    // certificate's id-pe-mtcCertificationAuthority extension.
    bundle —f the CAtension.        MTCCertificationAuthority authority = ca.authorityInfo(BigInteger.ZERO)
    MerkleTreeCertificateValidator.ValidationParams params =            new MerkleTreeCertificateValidator.ValidationParams(                cosigners, hashFunc, /*minCosignatures=*/ 1, authority)
    let valid: Bool = MerkleTreeCertificateValidator.validateCertificate(cert, params)
    (if(stdout.println("Validation result:     " + (valid) { "PASS" } else { "FAIL")) })
    }

    static public func generateEd25519KeyPair(random: SecureRandom): AsymmetricCipherKeyPair {
    let gen: Ed25519KeyPairGenerator = Ed25519KeyPairGenerator()
    gen.init(new Ed25519KeyGenerationParameters(random))
    return gen.generateKeyPair()
    }

    static public func buildEECert(issuer: X500Name, serial: BigInt, spki: SubjectPublicKeyInfo, signer: ContentSigner): X509CertificateHolder {
    let now: Int64 = time()
    let builder: X509v3CertificateBuilder = new X509v3CertificateBuilder(            issuer, serial,            new Date(now), new Date(now + 24L * 60 * 60 * 1000),            new X500Name("CN=mtc-example-ee"), spki)
    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
    return builder.build(signer)
    }

}