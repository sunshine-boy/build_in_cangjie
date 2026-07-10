// PublicKeyRingBlob.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.PublicKeyRingBlob
// 模块: bouncycastle::gpg::keybox

use bouncycastle::openpgp::PGPPublicKeyRing
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use std::collection
use std::io

class PublicKeyRingBlob {

    public func getPGPPublicKeyRing(): PGPPublicKeyRing {
    if (this.type == BlobType.OPEN_PGP_BLOB)        {
            return new PGPPublicKeyRing(
                getKeyBytes(), fingerPrintCalculator) {
    }
    throw new IllegalStateException("Blob is not PGP blob, it is " + type.name())
    }

}