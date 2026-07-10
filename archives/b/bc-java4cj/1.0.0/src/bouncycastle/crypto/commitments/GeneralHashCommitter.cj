// GeneralHashCommitter.cj — 自动翻译
// 源: org.bouncycastle.crypto.commitments.GeneralHashCommitter
// 模块: bouncycastle::crypto::commitments

use bouncycastle::crypto::Commitment
use bouncycastle::crypto::Committer
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::util::Arrays
use std::security

class differs {

    public func commit(message: Array<Int8>): Commitment {
    if (message.size > byteLength / 2)        {
            throw new DataLengthException("Message to be committed to too large for digest.") {
    }
    let w: Array<Int8> = Array<Int8>(byteLength - message.size)
    random.nextBytes(w)
    return new Commitment(w, calculateCommitment(w, message))
    }

    public func isRevealed(commitment: Commitment, message: Array<Int8>): Bool {
    if (message.size + commitment.getSecret().length != byteLength)        {
            throw new DataLengthException("Message and witness secret lengths do not match.") {
    }
    let calcCommitment: Array<Int8> = calculateCommitment(commitment.getSecret(), message)
    return Arrays.constantTimeAreEqual(commitment.getCommitment(), calcCommitment)
    }

    public func calculateCommitment(w: Array<Int8>, message: Array<Int8>): Array<Int8> {
    let commitment: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.update(w, 0, w.size)
    digest.update(message, 0, message.size)
    digest.update((byte)((message.size >>> 8)))
    digest.update((byte)(message.size))
    digest.doFinal(commitment, 0)
    return commitment
    }

}