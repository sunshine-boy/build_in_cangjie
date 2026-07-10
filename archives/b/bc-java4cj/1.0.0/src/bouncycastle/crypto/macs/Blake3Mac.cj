// Blake3Mac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.Blake3Mac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Mac
use bouncycastle::crypto::digests::Blake3Digest
use bouncycastle::crypto::params::Blake3Parameters
use bouncycastle::crypto::params::KeyParameter

class Blake3Mac {

    public func getAlgorithmName(): String {
    return theDigest.getAlgorithmName() + "Mac"
    }

    public func init(pParams: final CipherParameters) {
    let myParams: CipherParameters = pParams
    if (myParams instanceof KeyParameter)        {
            myParams = Blake3Parameters.key(((KeyParameter)myParams).getKey()) {
    }
    if (!(myParams instanceof Blake3Parameters))        {
            throw new IllegalArgumentException("Invalid parameter passed to Blake3Mac init - "
                + pParams.type.getName()) {
    }
    final Blake3Parameters myBlakeParams = (Blake3Parameters)myParams
    if (myBlakeParams.getKey() == null)        {
            throw new IllegalArgumentException("Blake3Mac requires a key parameter.") {
    }
    // Configure the digest
    digest */        theDigest.init(myBlakeParams)
    }

    public func getMacSize(): Int64 {
    return theDigest.getDigestSize()
    }

    public func update(in: final byte) {
    theDigest.update(in)
    }

    public func doFinal(out: Array<final byte>, outOff: final int): Int64 {
    return theDigest.doFinal(out, outOff)
    }

    public func reset() {
    theDigest.reset()
    }

}