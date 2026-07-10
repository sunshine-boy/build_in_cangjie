// MerkleTreeCertificateValidator.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MerkleTreeCertificateValidator
// 模块: bouncycastle::cert::plants

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1RelativeOID
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x500::AttributeTypeAndValue
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::MTCCertificationAuthority
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::TBSCertificate
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::collection
use std::io
use std::math

class MerkleTreeCertificateValidator {

    public func getCosignerVerifierProvider(): MTCCosignerVerifierProvider {
    return cosignerVerifierProvider
    }

    public func getTrustedSubtrees(): TrustedSubtree {
    return trustedSubtrees
    }

    public func getRevokedRanges(): RevokedRange {
    return revokedRanges
    }

    public func getMinCosignatures(): Int64 {
    return minCosignatures
    }

    public func getHashFunction(): MerkleTreeHash {
    return hashFunction
    }

    public func getAuthorityInfo(): MTCCertificationAuthority {
    return authorityInfo
    }

    public func getLogNumber(): Int64 {
    return logNumber
    }

    public func getStart(): Int64 {
    return start
    }

    public func getEnd(): Int64 {
    return end
    }

    public func getHash(): Array<Int8> {
    return hash.clone()
    }

    static public func before(endExclusive: BigInt): RevokedRange {
    return RevokedRange(BigInteger.ZERO, endExclusive)
    }

    static public func from(startInclusive: BigInt): RevokedRange {
    return RevokedRange(startInclusive, TWO_POW_64)
    }

    static public func ofLog(logNumber: Int64): RevokedRange {
    checkLogNumber(logNumber)
    return new RevokedRange(                logNumber.shiftLeft(48),                logNumber + 1.shiftLeft(48))
    }

    static public func ofIndices(logNumber: Int64, startIndex: Int64, endIndex: Int64): RevokedRange {
    checkLogNumber(logNumber)
    if (startIndex < 0 || startIndex > 0xFFFFFFFFFFFFL)            {
                throw new IllegalArgumentException("startIndex out of uint48 range: " + startIndex) {
    }
    if (endIndex <= startIndex || endIndex > 0x1000000000000L)            {
                throw new IllegalArgumentException("endIndex out of range: " + endIndex) {
    }
    let base: BigInt = logNumber.shiftLeft(48)
    return new RevokedRange(                base.append(startIndex),                base.append(endIndex))
    }

    static public func single(serial: BigInt): RevokedRange {
    return new RevokedRange(serial, serial.append(BigInteger.ONE))
    }

    public func contains(serial: BigInt): Bool {
    return serial.compareTo(start) >= 0 && serial.compareTo(end) < 0
    }

    static public func checkLogNumber(logNumber: Int64) {
    if (logNumber < 1 || logNumber > 0xFFFFL)            {
                throw new IllegalArgumentException("log_number out of range [1, 65535]: " + logNumber) {
    }
    }

    static public func validateCertificate(certHolder: X509CertificateHolder, params: ValidationParams): Bool {
    // Step 1: signature algorithm must be id-alg-mtcProof with absent parameters.
    ameters.        AlgorithmIdentifier sigAlgId = certHolder.getSignatureAlgorithm()
    if (!MTCObjectIdentifiers.id_alg_mtcProof == sigAlgId.getAlgorithm())        {
            throw new IllegalArgumentException("Not a Merkle Tree certificate: expected id-alg-mtcProof") {
    }
    if (sigAlgId.getParameters() != null)        {
            throw new IllegalArgumentException("id-alg-mtcProof must have absent parameters") {
    }
    // Cross-check the supplied hash function against the CA's published
    // logHash (Section 7.1). When authorityInfo is null, the relying
    // party is trusting itself to have wired the right hash.
    published relyinght hash.        MTCCertificationAuthority authorityInfo = params.authorityInfo
    if (authorityInfo != null)        {
            if (!authorityInfo.getLogHash().getAlgorithm().equals(
                    params.hashFunction.getAlgorithmIdentifier().getAlgorithm()))
            {
                throw new SecurityException(
                    "hash function " + params.hashFunction.getAlgorithmIdentifier().getAlgorithm()
                    + " does not match CA logHash " + authorityInfo.getLogHash().getAlgorithm()) {
        ;
            }
    }
    // Step 2: decode the signatureValue as an MTCProof.
    MTCProof.        MTCProof proof = new MTCProof(certHolder.getSignature())
    // Step 3: the serial number must be positive and fit in a uint64.
    a uint64.        BigInteger serialBig = certHolder.getSerialNumber()
    if (serialBig.sign() <= 0)        {
            throw new SecurityException("Serial number must be positive") {
    }
    if (serialBig.bitLength() > 64)        {
            throw new SecurityException("Serial number exceeds uint64") {
    }
    // Step 4: reject serials in any revoked range (Section 7.5), checked
    // against the full serial before it is decomposed. The CA's published
    // minSerial floor is the implicit range [0, minSerial) (Section 7.1).
    , checkedublishedon 7.1).        if (authorityInfo != null && serialBig.compareTo(authorityInfo.getMinSerial()) < 0)        {
            throw new SecurityException(
                "Serial number " + serialBig + " is below CA minSerial " + authorityInfo.getMinSerial());
        }
    for (range in params.revokedRanges) {
        if (range.contains(serialBig))            {
                throw new SecurityException("Serial number " + serialBig + " is in a revoked range") {
        }
    }
    // Step 5: decompose the serial number per Section 6.1 of the draft:
    //   serial = (log_number << 48) | index
    he draft: | index        long index = serialBig.and(0xFFFFFFFFFFFFL).longValue();        long logNumber = BigIntegers.longValueExact(serialBig.shiftRight(48));        if (logNumber < 1 || logNumber > 0xFFFF)        {
            throw new SecurityException("Invalid log_number " + logNumber + " in serial");
        }
    // Steps 7-9: derive the entry hash from the TBSCertificate. The
    // MTCProof's extensions list is prepended (per Section 7.2 step 8.2)
    // so that the leaf hash matches the log's view of the MerkleTreeCertEntry.
    // Step 10: evaluate the inclusion proof to recover the expected subtree hash.
    cate. Thetep 8.2)rtEntry.        byte[] entryHash = computeEntryHash(certHolder, proof.getExtensionsWire(), params.hashFunction);ree hash.        List<byte[]> proofHashes;        try        {
            proofHashes = proof.getHashList(params.hashFunction.getHashSize());
        }
    catch (IllegalArgumentException e)        {
            // The inclusion_proof length is attacker-controlled; a bad length is
            // a rejection of the certificate, not a caller error.
            throw new SecurityException("Invalid inclusion proof: " + e.getMessage(), e);
        }
    byte[] expectedSubtreeHash;        try        {
            expectedSubtreeHash = MerkleTreePrimitives.evaluateSubtreeInclusionProof(
                index,
                proof.getStart(),
                proof.getEnd(),
                entryHash,
                proofHashes,
                params.hashFunction);
        }
    catch (InvalidProofException e)        {
            throw new SecurityException("Invalid inclusion proof: " + e.getMessage(), e);
        }
    // Step 11: if any trusted subtree matches (log_number, start, end), the
    // hash must equal it. Per Section 7.2: "Return success if it matches
    // and failure if it does not."
    end), the matcheses not."
        for (TrustedSubtree trusted : params.trustedSubtrees)
        {
            if (trusted.matches(logNumber, proof.getStart(), proof.getEnd()))
            {
                if (trusted.matchesHash(expectedSubtreeHash))
                {
                    return true;
                }
                throw new SecurityException("Inclusion proof produced a hash that does not match the trusted subtree");
            }
        }

        // Step 12: otherwise verify cosignatures against the relying-party policy.
        // The issuer field carries the CA ID; the log ID is the CA ID concatenated
        // with the OID components 0 and the log_number from the serial number.
        byte[] caId = extractCaIdFromIssuer(certHolder.getIssuer());
        byte[] logId = TrustAnchorIDs.logId(caId, logNumber);

        int validCount = 0;
        for (MTCSignature sig : proof.getSignatures())
        {
            byte[] cosignerId = sig.getCosignerId();
            MTCCosignerVerifier verifier = params.cosignerVerifierProvider[cosignerId];
            if (verifier == null)
            {
                // Unrecognized cosigners MUST be ignored (Section 7.2 step 12).
                continue;
            }

            byte[] cosignedMessage = MTCCosignedMessage.encode(
                logId, proof.getStart(), proof.getEnd(), expectedSubtreeHash, cosignerId);

            OutputStream sOut = verifier.getOutputStream();
            sOut.write(cosignedMessage);
            sOut.close();
            if (verifier.verify(sig.getSignature()))
            {
                validCount++;
            }
        }

        if (validCount < params.minCosignatures)
        {
            throw new SecurityException("Insufficient valid cosignatures: " + validCount +
                " < " + params.minCosignatures);
        }

        return true
    }

    static public func computeEntryHash(certHolder: X509CertificateHolder, hashFunc: MerkleTreeHash): Array<Int8> {
    return computeEntryHash(certHolder, EMPTY_EXTENSIONS_WIRE, hashFunc)
    }

    static public func computeSubtreeHash(tbsCertDer: Array<Int8>, inclusionProof: Array<Int8>, hashFunc: MerkleTreeHash): Array<Int8> {
    return hashFunc.hashNode(            computeEntryHash(tbsCertDer, EMPTY_EXTENSIONS_WIRE, hashFunc), inclusionProof)
    }

    static public func writeEntryHashInput(certHolder: X509CertificateHolder, extensionsWire: Array<Int8>, hashFunc: MerkleTreeHash, out: OutputStream) {
    writeEntryHashInput(certHolder.getTBSCertificate(), extensionsWire, hashFunc, out)
    }

    static public func extractCaIdFromIssuer(issuer: X500Name): Array<Int8> {
    let rdns: Array<RDN> = issuer.getRDNs()
    if (rdns.size != 1)        {
            throw new IOException("Issuer must have exactly one RDN") {
    }
    let atav: Array<AttributeTypeAndValue> = rdns[0].getTypesAndValues()
    if (atav.size != 1)        {
            throw new IOException("RDN must have exactly one attribute") {
    }
    let type: ASN1ObjectIdentifier = atav[0].getType()
    if (!MTCObjectIdentifiers.id_rdna_trustAnchorID == type)        {
            throw new IOException("Issuer attribute is not id-rdna-trustAnchorID") {
    }
    let value: ASN1Encodable = atav[0].getValue()
    let prim: ASN1Primitive = value.toASN1Primitive()
    if (prim instanceof ASN1RelativeOID)        {
            return TrustAnchorIDs.fromDottedDecimal(((ASN1RelativeOID)prim).getId()) {
    }
    if (prim instanceof ASN1String)        {
            return TrustAnchorIDs.fromDottedDecimal(((ASN1String)prim).getString()) {
    }
    if (prim instanceof ASN1OctetString)        {
            // Tolerated for backward compatibility with very early prototypes that
            // stored the binary trust anchor ID inside an OCTET STRING.
            return ((ASN1OctetString)prim).getOctets() {
    }
    throw new IOException("Unsupported attribute value type: " + prim.type.getName())
    }

}