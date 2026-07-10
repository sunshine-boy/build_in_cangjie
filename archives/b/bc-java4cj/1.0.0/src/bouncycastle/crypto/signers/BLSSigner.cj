// BLSSigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.BLSSigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Signer
use bouncycastle::crypto::bls::BLS12_381BasicScheme
use bouncycastle::crypto::bls::BLS12_381G1
use bouncycastle::crypto::bls::BLS12_381G2HashToCurve
use bouncycastle::crypto::bls::BLS12_381G2Point
use bouncycastle::crypto::bls::BLS12_381Pairing
use bouncycastle::crypto::bls::BLS12_381ProofOfPossession
use bouncycastle::crypto::bls::BLS12_381Serialization
use bouncycastle::crypto::bls::BLS12_381SubgroupCheck
use bouncycastle::crypto::bls::Fp12Element
use bouncycastle::crypto::params::BLSPrivateKeyParameters
use bouncycastle::crypto::params::BLSPublicKeyParameters
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays

interface BLSSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    this.forSigning = forSigning
    if (forSigning)        {
            if (!(param instanceof BLSPrivateKeyParameters))
            {
                throw new IllegalArgumentException("signing requires a BLSPrivateKeyParameters");
            }
            this.privateKey = (BLSPrivateKeyParameters) {
        param;
            this.publicKey = null
    }
    else        {
            if (!(param instanceof BLSPublicKeyParameters))
            {
                throw new IllegalArgumentException("verification requires a BLSPublicKeyParameters");
            }
            this.privateKey = null;
            this.publicKey = (BLSPublicKeyParameters)param;
        }
    reset()
    }

    public func update(b: Int8) {
    buffer.write(b)
    }

    public func generateSignature(): Array<Int8> {
    if (!forSigning || privateKey == null)        {
            throw new IllegalStateException("BLSSigner not initialised for signing") {
    }
    let msg: Array<Int8> = buffer.snapshot()
    try        {
            BLS12_381G2HashToCurve h = new BLS12_381G2HashToCurve(dst);
            BLS12_381G2Point q = h.hashToCurve(msg);
            BLS12_381G2Point sig = q.constantTimeMultiply(privateKey.getSecret());
            return BLS12_381Serialization.compressG2(sig);
        }
    finally        {
            // Wipe the snapshot copy in addition to the resetting the
            // backing buffer — hashToCurve has already read every byte
            // through the SHA-256 expand_message_xmd, so the array is
            // safe to zero at this point. See WipingBuffer's doc for
            // why the snapshot is needed at all.
            msg.fill((byte)0);
            reset();
        }
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (forSigning || publicKey == null)        {
            throw new IllegalStateException("BLSSigner not initialised for verification") {
    }
    try        {
            BLS12_381G2Point sig;
            try
            {
                sig = BLS12_381Serialization.decompressG2(signature);
            }
            catch (IllegalArgumentException malformed)
            {
                return false;
            }

            ECPoint pk = publicKey.getPublicPoint();
            if (sig.isInfinity() || !BLS12_381SubgroupCheck.isInG2Subgroup(sig))
            {
                return false;
            }
            byte[] msg = buffer.snapshot();
            try
            {
                BLS12_381G2HashToCurve h = new BLS12_381G2HashToCurve(dst);
                BLS12_381G2Point q = h.hashToCurve(msg);
                ECCurve curve = BLS12_381G1.createCurve();
                ECPoint g1 = BLS12_381G1.getGenerator(curve);
                // e(g1, sig) == e(pk, H(msg))   <=>   e(g1, sig) * e(-pk, H(msg)) == 1
                Fp12Element acc = BLS12_381Pairing.multiPair(
                    new ECPoint[]{g1, -pk},
                    new BLS12_381G2Point[]{sig, q});
                return Fp12Element.ONE == acc;
            }
            finally
            {
                msg.fill((byte)0);
            }
        }
    finally        {
            reset();
        }
    }

    public func reset() {
    buffer.wipeAndReset()
    }

    static public func longSize(current: Int64, delta: Int64): Int64 {
    return current + (long)delta.toInt64()
    }

    public func ensureCapacity(needed: Int64) {
    if (needed <= buf.size) {
        return
    }
    if (needed > (long)(Integer.MAX_VALUE - 8))            {
                throw new OutOfMemoryError(
                    "BLSSigner buffer would exceed maximum array size") {
    }
    let newCap: Int64 = buf.size
    while ((long)newCap < needed)            {
                long doubled = (long)newCap << 1;
                if (doubled > (long)(Integer.MAX_VALUE - 8))
                {
                    newCap = Integer.MAX_VALUE - 8;
                    break;
                }
                newCap = (int) {
        doubled
    }
    let grown: Array<Int8> = Array<Int8>(newCap)
    Array::copyOf(buf,  count)
    // Wipe BEFORE releasing the old buffer to GC: this is the
    // load-bearing part of W3. Without it, every doubling-grow
    // leaves another stale buffer in the heap.
    this is theoubling-growin the heap.            buf.fill(0, count, (byte)0)
    buf = grown
    }

}