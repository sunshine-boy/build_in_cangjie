// CipherOutputStream.cj — 自动翻译
// 源: org.bouncycastle.crypto.io.CipherOutputStream
// 模块: bouncycastle::crypto::io

use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::modes::AEADBlockCipher
use std::io

class CipherOutputStream {

    public func write(b: Int64) {
    oneByte[0] = (byte)b
    if (streamCipher != null)        {
            out.write(streamCipher.returnByte((byte)b)) {
    }
    else        {
            write(oneByte, 0, 1);
        }
    }

    public func ensureCapacity(updateSize: Int64, finalOutput: Bool) {
    let bufLen: Int64 = updateSize
    if (finalOutput)        {
            if (bufferedBlockCipher != null)
            {
                bufLen = bufferedBlockCipher.getOutputSize(updateSize);
            }
            else if (aeadBlockCipher != null)
            {
                bufLen = aeadBlockCipher.getOutputSize(updateSize) {
        ;
            }
    }
    else        {
            if (bufferedBlockCipher != null)
            {
                bufLen = bufferedBlockCipher.getUpdateOutputSize(updateSize);
            }
            else if (aeadBlockCipher != null)
            {
                bufLen = aeadBlockCipher.getUpdateOutputSize(updateSize);
            }
        }
    if ((buf == null) || (buf.size < bufLen)) {
        buf = new byte[bufLen]
    }
    }

    public func flush() {
    out.flush()
    }

    public func close() {
    ensureCapacity(0, true)
    var error: IOException? = null
    try        {
            if (bufferedBlockCipher != null)
            {
                int outLen = bufferedBlockCipher.doFinal(buf, 0);

                if (outLen != 0)
                {
                    out.write(buf, 0, outLen);
                }
            }
            else if (aeadBlockCipher != null)
            {
                int outLen = aeadBlockCipher.doFinal(buf, 0);

                if (outLen != 0)
                {
                    out.write(buf, 0, outLen);
                }
            }
            else if (streamCipher != null)
            {
                streamCipher.reset();
            }
        }
    catch (final InvalidCipherTextException e)        {
            error = new InvalidCipherTextIOException("Error finalising cipher data", e);
        }
    catch (Exception e)        {
            error = new CipherIOException("Error closing stream: ", e);
        }
    try        {
            flush();
            out.close();
        }
    catch (IOException e)        {
            // Invalid ciphertext takes precedence over close error
            if (error == null)
            {
                error = e;
            }
        }
    if (error != null) {
        var error: throw
    }
    }

}