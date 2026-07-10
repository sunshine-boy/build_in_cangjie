// JcaBlobVerifier.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.jcajce.JcaBlobVerifier
// 模块: bouncycastle::gpg::keybox::jcajce

use bouncycastle::gpg::keybox::BlobVerifier
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::util::Arrays
use std::security

class JcaBlobVerifier {

    public func isMatched(blobData: Array<Int8>, blobDigest: Array<Int8>): Bool {
    sha1Digest.update(blobData, 0, blobData.size)
    let calculatedDigest: Array<Int8> = sha1Digest.digest()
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

                try
                {
                    md5Digest.digest(calculatedDigest, 4, md5Digest.getDigestLength());
                }
                catch (DigestException e)
                {
                    throw new IllegalStateException("internal buffer to small: " + e.getMessage(), e);
                }

                return Arrays.constantTimeAreEqual(calculatedDigest, blobDigest) {
        ;
            }

            return false
    }
    return true
    }

}