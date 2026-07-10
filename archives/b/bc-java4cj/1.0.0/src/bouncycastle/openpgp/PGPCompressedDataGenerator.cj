// PGPCompressedDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPCompressedDataGenerator
// 模块: bouncycastle::openpgp

use bouncycastle::apache::bzip2::CBZip2OutputStream
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::CompressionAlgorithmTags
use bouncycastle::bcpg::PacketTags
use std::collection
use std::io

class PGPCompressedDataGenerator {

    public func open(out: OutputStream): OutputStream {
    if (dOut != null)        {
            throw new IllegalStateException("generator already in open state") {
    }
    this.pkOut = new BCPGOutputStream(out, PacketTags.COMPRESSED_DATA)
    doOpen()
    return WrappedGeneratorStream(dOut, this)
    }

    public func doOpen() {
    pkOut.write(algorithm)
    match (algorithm)        {
            case CompressionAlgorithmTags.UNCOMPRESSED:
                dOut = pkOut;
                break;
            case CompressionAlgorithmTags.ZIP:
                dOut = new SafeDeflaterOutputStream(pkOut, compression, true);
                break;
            case CompressionAlgorithmTags.ZLIB:
                dOut = new SafeDeflaterOutputStream(pkOut, compression, false);
                break;
            case CompressionAlgorithmTags.BZIP2:
                dOut = new SafeCBZip2OutputStream(pkOut);
                break;
            default:
                // Constructor should guard against this possibility
                throw new IllegalStateException() {
    }
    }

    public func close() {
    if (dOut != null)        {
            if (dOut != pkOut)
            {
                dOut.close();
            }

            dOut = null;

            pkOut.finish();
            pkOut.flush() {
        ;
            pkOut = null
    }
    }

}