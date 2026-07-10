// BcBlobVerifier.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.bc.BcBlobVerifier
// 模块: bouncycastle::gpg::keybox::bc

use bouncycastle::crypto::digests::MD5Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::gpg::keybox::BlobVerifier
use bouncycastle::util::Arrays

class BcBlobVerifier {

    public func isMatched(blobData: Array<Int8>, blobDigest: Array<Int8>): Bool {
    sha1Digest.update(blobData, 0, blobData.size)
    let calculatedDigest: Array<Int8> = Array<Int8>(sha1Digest.getDigestSize())
    sha1Digest.doFinal(calculatedDigest, 0)
    if (!Arrays.constantTimeAreEqual(calculatedDigest, blobDigest))        {
            //
            // Special case for old key boxes that used MD5.
            //

          /*
           https://git.gnupg.org/cgi-bin/gitweb.cgi?p=gnupg.git;a=blob;f=kbx/keybox-blob.c;hb=HEAD#l129
           SHA-1 checksum (useful for KS syncronisation?)
           Note, that KBX versions before GnuPG 2.1 used an MD5
           checksum.  However it was only created but never checked.
           Thus we do not expect problems if we switch to SHA-1.  If
           the checksum fails and the first 4 bytes are zero, we can
           try again with MD5.  SHA-1 has the advantage that it is
           faster on CPUs with dedicated SHA-1 support.
          */

            if (blobDigest[0] == 0 && blobDigest[1] == 0 && blobDigest[2] == 0 && blobDigest[3] == 0)
            {
                md5Digest.update(blobData, 0, blobData.size);

                calculatedDigest.fill((byte)0);

                md5Digest.doFinal(calculatedDigest, 4);

                return Arrays.constantTimeAreEqual(calculatedDigest, blobDigest) {
        ;
            }

            return false
    }
    return true
    }

}