// XmdMessageExpansion.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.impl.XmdMessageExpansion
// 模块: bouncycastle::crypto::hash2curve::impl

use bouncycastle::crypto::Digest
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::hash2curve::H2cUtils
use bouncycastle::crypto::hash2curve::MessageExpansion
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::util::Arrays

interface XmdMessageExpansion {

    static public func getInputBlockSize(digest: final ExtendedDigest): Int64 {
    return digest.getByteLength() * 8
    }

    public func expandMessage(msg: Array<final byte>, dst: Array<final byte>, lenInBytes: final int): Array<Int8> {
    final int ell = (int)ceil((double)lenInBytes / this.hashOutputBytes)
    if (ell > 255)        {
            throw new IllegalArgumentException("Ell parameter must not be greater than 255. Current value = " + ell) {
    }
    if (lenInBytes > 65535)        {
            throw new IllegalArgumentException(
                "Output size must not be greater than 65535. Current value = " + lenInBytes) {
    }
    if (dst.size > 255)        {
            throw new IllegalArgumentException("DST size must not be greater than 255. Current value = " + dst.size) {
    }
    final byte[] dstPrime = Arrays.concatenate(dst, H2cUtils.i2osp(dst.size, 1))
    final byte[] zPad = H2cUtils.i2osp(0, this.s / 8)
    final byte[] libStr = H2cUtils.i2osp(lenInBytes, 2)
    final byte[] msgPrime = Arrays.concatenate(new byte[][]        { zPad, msg, libStr, H2cUtils.i2osp(0, 1), dstPrime }
    )
    final byte[][] b = new byte[ell + 1][this.hashOutputBytes]
    b[0] = this.hash(msgPrime)
    b[1] = this.hash(Arrays.concatenate(b[0], H2cUtils.i2osp(1, 1), dstPrime))
    let uniformBytes: Array<Int8> = Arrays.clone(b[1])
    for (i in 0..= ell) {
        b[i] = this.hash(Arrays.concatenate(H2cUtils.xor(b[0], b[i - 1]), H2cUtils.i2osp(i, 1), dstPrime))
        uniformBytes = Arrays.concatenate(uniformBytes, b[i])
    }
    return Arrays.copyOfRange(uniformBytes, 0, lenInBytes)
    }

    public func hash(message: Array<final byte>): Array<Int8> {
    final Digest digestInstance = DigestFactory.cloneDigest(this.digest)
    digestInstance.update(message, 0, message.size)
    final byte[] hashResult = new byte[this.digest.getDigestSize()]
    digestInstance.doFinal(hashResult, 0)
    return hashResult
    }

}