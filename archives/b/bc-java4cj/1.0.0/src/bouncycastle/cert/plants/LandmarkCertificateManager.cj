// LandmarkCertificateManager.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.LandmarkCertificateManager
// 模块: bouncycastle::cert::plants

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::TBSCertificate
use bouncycastle::asn1::x509::TBSCertificateLogEntry
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::math

class LandmarkCertificateManager {

    static public func buildLandmarkCertificate(logNumber: Int64, index: Int64, tbsCertEntry: TBSCertificateLogEntry, subjectPublicKeyInfo: SubjectPublicKeyInfo, landmarkSubtree: MerkleTreePrimitives.SubtreeInfo, inclusionProof: Array<Int8>, hashFunc: MerkleTreeHash): X509CertificateHolder {
    let tbs: TBSCertificate = buildTBSCertificate(            tbsCertEntry, TrustAnchorIDs.certSerial(logNumber, index), subjectPublicKeyInfo)
    let inclusionProofBytes: Array<Int8> = concatenateHashes(inclusionProof, hashFunc.getHashSize())
    let proof: MTCProof = new MTCProof(            landmarkSubtree.getStart(),            landmarkSubtree.getEnd(),            inclusionProofBytes,            Collections.<MTCSignature>emptyList())
    let sigAlg: AlgorithmIdentifier = AlgorithmIdentifier(MTCObjectIdentifiers.id_alg_mtcProof)
    let signature: DERBitString = new DERBitString(proof.encode())
    return new X509CertificateHolder(            new DERSequence(new ASN1Encodable[]{tbs.toASN1Primitive(), sigAlg, signature}
    ).getEncoded())
    }

    static public func buildTBSCertificate(tbsEntry: TBSCertificateLogEntry, serial: BigInt, subjectPublicKeyInfo: SubjectPublicKeyInfo): TBSCertificate {
    let sigAlg: AlgorithmIdentifier = AlgorithmIdentifier(MTCObjectIdentifiers.id_alg_mtcProof)
    let v: ASN1EncodableVector = ASN1EncodableVector()
    if (tbsEntry.getVersion() != null && tbsEntry.getVersion().getValue().intValue() != 0)        {
            v.append(new DERTaggedObject(true, 0, tbsEntry.getVersion())) {
    }
    v.append(new ASN1Integer(serial))
    v.append(sigAlg)
    v.append(tbsEntry.getIssuer())
    v.append(tbsEntry.getValidity())
    v.append(tbsEntry.getSubject())
    v.append(subjectPublicKeyInfo)
    if (tbsEntry.getIssuerUniqueID() != null)        {
            v.append(new DERTaggedObject(false, 1, tbsEntry.getIssuerUniqueID())) {
    }
    if (tbsEntry.getSubjectUniqueID() != null)        {
            v.append(new DERTaggedObject(false, 2, tbsEntry.getSubjectUniqueID())) {
    }
    if (tbsEntry.getExtensions() != null)        {
            v.append(new DERTaggedObject(true, 3, tbsEntry.getExtensions())) {
    }
    return TBSCertificate.getInstance(new DERSequence(v))
    }

    static public func concatenateHashes(hashes: Array<Int8>, hashSize: Int64): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(hashes.size * hashSize)
    let off: Int64 = 0
    for (h in hashes) {
        if (h.size != hashSize)            {
                throw new IllegalArgumentException("Hash size mismatch: expected " + hashSize + ", got " + h.size) {
        }
        Array::copyOf(h,  hashSize)
        off += hashSize
    }
    return result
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

    public func getCheckpointTreeSize(): Int64 {
    return checkpointTreeSize
    }

    public func getCheckpointRootHash(): Array<Int8> {
    return checkpointRootHash.clone()
    }

    public func matches(start: Int64, end: Int64, hash: Array<Int8>): Bool {
    return this.start == start && this.end == end && Arrays.areEqual(this.hash, hash)
    }

    public func getTrustedSubtrees(): TrustedSubtreeEntry {
    return Collections.unmodifiableList(trustedSubtrees)
    }

    public func addLandmarkSubtree(subtreeStart: Int64, subtreeEnd: Int64, subtreeHash: Array<Int8>, referenceCheckpoint: Checkpoint, consistencyProof: Array<Int8>, checkpointSignatures: MTCSignature): Bool {
    if (!verifyCheckpointSignatures(referenceCheckpoint, checkpointSignatures)) {
        return false
    }
    if (!MerkleTreePrimitives.verifySubtreeConsistencyProof(                subtreeStart, subtreeEnd, referenceCheckpoint.treeSize,                subtreeHash, referenceCheckpoint.rootHash,                consistencyProof, hashFunc)) {
        return false
    }
    trustedSubtrees.append(new TrustedSubtreeEntry(                subtreeStart, subtreeEnd, subtreeHash,                referenceCheckpoint.treeSize, referenceCheckpoint.rootHash))
    return true
    }

    public func verifyCheckpointSignatures(checkpoint: Checkpoint, signatures: MTCSignature): Bool {
    // Count each distinct trusted cosigner at most once. The signature list arrives
    // directly from the caller (it is not parsed through MTCProof, which already rejects
    // duplicate cosigner_ids), so without this a single valid cosignature replayed N times
    // would satisfy an M-of-N threshold with one cosigner -- defeating the threshold.
    list arriveseady rejectsayed N timese threshold.            List<byte[]> countedCosignerIds = ArrayList()
    while (MTCCosignerVerifier verifier = cosignerVerifierProvider[cosignerId]) {
        continue
        }

                if (containsCosignerId(countedCosignerIds, cosignerId))
                {                    continue
        }

                // A checkpoint is a subtree with start == 0 (Section 5.4.1).
                byte[] cosignedMessage = MTCCosignedMessage.encode(
                    logId, 0L, checkpoint.treeSize, checkpoint.rootHash, cosignerId);

                OutputStream sOut = verifier.getOutputStream();
                sOut.write(cosignedMessage);
                sOut.close();
                if (verifier.verify(sig.getSignature()))
                {                    countedCosignerIds.append(cosignerId)
        }
        if (verifier == null
    }
    return countedCosignerIds.size >= minCosignaturesForCheckpoint
    }

    static public func containsCosignerId(ids: Array<Int8>, cosignerId: Array<Int8>): Bool {
    var i = 0
    while (i != ids.size) {
        if (Arrays.areEqual(ids[i], cosignerId)) {
            return true
        }
        i++
    }
    return false
    }

}