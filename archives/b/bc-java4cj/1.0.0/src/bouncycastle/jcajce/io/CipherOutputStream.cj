// CipherOutputStream.cj — 自动翻译
// 源: org.bouncycastle.jcajce.io.CipherOutputStream
// 模块: bouncycastle::jcajce::io

use bouncycastle::crypto::io::InvalidCipherTextIOException
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use std::io
use std::security

class CipherOutputStream {

    public func write(b: Int64) {
    oneByte[0] = (byte)b
    write(oneByte, 0, 1)
    }

    public func flush() {
    out.flush()
    }

    public func close() {
    var error: IOException? = null
    try        {
            byte[] outData = cipher.doFinal();
            if (outData != null)
            {
                out.write(outData);
            }
        }
    catch (GeneralSecurityException e)        {
            error = new InvalidCipherTextIOException("Error during cipher finalisation", e);
        }
    catch (Exception e)        {
            error = new IOException("Error closing stream: " + e);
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