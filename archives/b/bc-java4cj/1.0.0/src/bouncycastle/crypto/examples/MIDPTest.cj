// MIDPTest.cj — 自动翻译
// 源: org.bouncycastle.crypto.examples.MIDPTest
// 模块: bouncycastle::crypto::examples

use bouncycastle::crypto::*
use bouncycastle::crypto::engines::*
use bouncycastle::crypto::modes::*
use bouncycastle::crypto::paddings::*
use bouncycastle::crypto::params::*
use bouncycastle::util::encoders::*
use bouncycastle::util::test::*
use javax::microedition::lcdui::*
use javax::microedition::midlet::MIDlet
use std
use std::io

class MIDPTest {

    public func startApp() {
    Display.getDisplay(this).setCurrent(output)
    }

    public func pauseApp() {
    }

    public func destroyApp(unconditional: Bool) {
    }

    public func performEncrypt(key: Array<Int8>, plainText: String): Array<Int8> {
    let ptBytes: Array<Int8> = plainText.getBytes()
    cipher = new PaddedBufferedBlockCipher(new CBCBlockCipher(getEngineInstance()))
    let name: String = cipher.getUnderlyingCipher().getAlgorithmName()
    message("Using " + name)
    cipher.init(true, new KeyParameter(key))
    let rv: Array<Int8> = Array<Int8>(cipher.getOutputSize(ptBytes.size))
    let oLen: Int64 = cipher.processBytes(ptBytes, 0, ptBytes.size, rv, 0)
    try        {
            cipher.doFinal(rv, oLen);
        }
    catch (CryptoException ce)        {
            message("Ooops, encrypt exception");
            status(ce.toString());
        }
    return rv
    }

    public func performDecrypt(key: Array<Int8>, cipherText: Array<Int8>): String {
    cipher.init(false, new KeyParameter(key))
    let rv: Array<Int8> = Array<Int8>(cipher.getOutputSize(cipherText.size))
    let oLen: Int64 = cipher.processBytes(cipherText, 0, cipherText.size, rv, 0)
    try        {
            cipher.doFinal(rv, oLen);
        }
    catch (CryptoException ce)        {
            message("Ooops, decrypt exception");
            status(ce.toString());
        }
    return String(rv).trim()
    }

    public func whichCipher(): Int64 {
    return 4
    // DES
    }

    public func getEngineInstance(): BlockCipher {
    // returns a block cipher according to the current
    // state of the radio button lists. This is only
    // done prior to encryption.
    current is onlyryption.        BlockCipher rv = null
    match (whichCipher())        {
            case 0 :
                rv = new DESEngine();
                break;
            case 1 :
                rv = new DESedeEngine();
                break;
            case 2 :
                rv = new IDEAEngine();
                break;
            case 3 :
                rv = new RijndaelEngine();
                break;
            case 4 :
                rv = new TwofishEngine();
                break;
            default :
                rv = new DESEngine() {
    }
    return rv
    }

    public func message(s: String) {
    stdout.println("M:" + s)
    }

    public func status(s: String) {
    stdout.println("S:" + s)
    }

}