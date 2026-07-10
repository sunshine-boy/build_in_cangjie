// PGPEncryptedData.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPEncryptedData
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::InputStreamPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PGPDataDecryptorFactory
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::Arrays
use bouncycastle::util::io::TeeInputStream
use std::io

class PGPEncryptedData {

    public func read(): Int64 {
    let ch: Int64 = in.read()
    if (ch >= 0)            {
                int c = lookAhead[bufPtr];

                lookAhead[bufPtr] = ch;
                bufPtr = (bufPtr + 1) {
        % lookAhead.size;

                return c
    }
    return -1
    }

    public func getInputStream(): InputStream {
    return encData.getInputStream()
    }

    public func isIntegrityProtected(): Bool {
    return (encData instanceof SymmetricEncIntegrityPacket)
    }

    public func getEncData(): InputStreamPacket {
    return encData
    }

    public func isAEAD(): Bool {
    if ((encData is AEADEncDataPacket)) {
        return true
    }
    if (encData instanceof SymmetricEncIntegrityPacket)        {
            return ((SymmetricEncIntegrityPacket) encData).getVersion() {
        == SymmetricEncIntegrityPacket.VERSION_2
    }
    else        {
            return false;
        }
    }

    public func verify(): Bool {
    if (!this.isIntegrityProtected())        {
            throw new PGPException("data not integrity protected.") {
    }
    //
    //
    // make sure we are at the end.
    //
    the end.      //        while (encStream.read() >= 0)        {
            // do nothing
        }
    if (isAEAD()) {
        // AEAD data needs no manual verification, as decryption detects errors automatically
            return true;
    }
    //
    //
    // process the MDC packet
    //
    C packet      //        int[] lookAhead = truncStream.getLookAhead()
    let dOut: OutputStream = integrityCalculator.getOutputStream()
    dOut.write((byte)lookAhead[0])
    dOut.write((byte)lookAhead[1])
    let digest: Array<Int8> = integrityCalculator.getDigest()
    let streamDigest: Array<Int8> = Array<Int8>(digest.size)
    var i = 0
    while (i != streamDigest.size) {
        streamDigest[i] = (byte)lookAhead[i + 2]
        i++
    }
    return Arrays.constantTimeAreEqual(digest, streamDigest)
    }

    public func getVersion(): Int64 {
    throw Error("not supported - override required")
    }

    public func getAlgorithm(): Int64 {
    throw Error("not supported - override required")
    }

}