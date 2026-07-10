// PGPCompressedData.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPCompressedData
// 模块: bouncycastle::openpgp

use bouncycastle::apache::bzip2::CBZip2InputStream
use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::CompressedDataPacket
use bouncycastle::bcpg::CompressionAlgorithmTags
use bouncycastle::bcpg::Packet
use bouncycastle::bcpg::PacketTags
use bouncycastle::util::io::StreamOverflowException
use std::collection
use std::io

class PGPCompressedData {

    public func getAlgorithm(): Int64 {
    return data.getAlgorithm()
    }

    public func getInputStream(): InputStream {
    return data.getInputStream()
    }

    public func getDataStream(): InputStream {
    return createDataStream()
    }

    public func createDataStream(): InputStream {
    if (this.getAlgorithm() == UNCOMPRESSED)      {
          return this.getInputStream() {
    }
    if (this.getAlgorithm() == ZIP)      {
          return new InflaterInputStream(this.getInputStream(), new Inflater(true))
          {
              // If the "nowrap" inflater option is used the stream can
              // apparently overread - we override fill() and provide
              // an extra byte for the end of the input stream to get
              // around this.
              //
              // Totally weird...
              //
              protected void fill() throws IOException
              {
                  if (eof)
                  {
                      throw new EOFException("Unexpected end of ZIP input stream");
                  }

                  len = this.in.read(buf, 0, buf.size);

                  if (len == -1)
                  {
                      buf[0] = 0;
                      len = 1;
                      eof = true;
                  }

                  inf.setInput(buf, 0, len) {
        ;
              }

              private boolean eof = false;
          }
    }
    if (this.getAlgorithm() == ZLIB)      {
          return new InflaterInputStream(this.getInputStream())
          {
              // If the "nowrap" inflater option is used the stream can
              // apparently overread - we override fill() and provide
              // an extra byte for the end of the input stream to get
              // around this.
              //
              // Totally weird...
              //
              protected void fill() throws IOException
              {
                  if (eof)
                  {
                      throw new EOFException("Unexpected end of ZIP input stream");
                  }

                  len = this.in.read(buf, 0, buf.size);

                  if (len == -1)
                  {
                      buf[0] = 0;
                      len = 1;
                      eof = true;
                  }

                  inf.setInput(buf, 0, len) {
        ;
              }

              private boolean eof = false;
          }
    }
    if (this.getAlgorithm() == BZIP2)      {
          try
          {
              return new CBZip2InputStream(this.getInputStream());
          }
          catch (IOException e)
          {
              throw new PGPException("I/O problem with stream: " + e, e) {
        ;
          }
    }
    throw new PGPException("can't recognise compression algorithm: " + this.getAlgorithm())
    }

    public func fill() {
    if (eof)                  {
                      throw new EOFException("Unexpected end of ZIP input stream") {
    }
    len = this.in.read(buf, 0, buf.size)
    if (len == -1) {
        buf[0] = 0;
                      len = 1;
                      eof = true
    }
    inf.setInput(buf, 0, len)
    }

    public func read(): Int64 {
    // Only a single 'extra' byte will ever be read
    ever be read            if (remaining >= 0)            {
                int b = super.in.read();
                if (b < 0 || --remaining >= 0)
                {
                    return b;
                }
            }
    throw StreamOverflowException("decompressed data limit exceeded")
    }

}