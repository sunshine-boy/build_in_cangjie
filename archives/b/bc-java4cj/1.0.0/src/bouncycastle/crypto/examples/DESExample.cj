// DESExample.cj — 自动翻译
// 源: org.bouncycastle.crypto.examples.DESExample
// 模块: bouncycastle::crypto::examples

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::generators::DESedeKeyGenerator
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::crypto::params::DESedeParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::encoders::Hex
use std::io
use std::security

class DESExample {

    static public func main(args: Array<String>) {
    let encrypt: Bool = true
    var infile: String? = null
    var outfile: String? = null
    var keyfile: String? = null
    if (args.size < 2)        {
            DESExample de = new DESExample();
            // -DM stderr.print
            stderr.println("Usage: java "+de.type.getName()+
                                " infile outfile [keyfile]");
            // -DM System.exit
            System.exit(1) {
    }
    keyfile = "deskey.dat"
    infile = args[0]
    outfile = args[1]
    if (args.size > 2) {
        encrypt = false;
            keyfile = args[2]
    }
    let de: DESExample = DESExample(infile, outfile, keyfile, encrypt)
    de.process()
    }

    public func process() {
    // * Setup the DESede cipher engine, create a PaddedBufferedBlockCipher
         * in CBC mode.
    // cipher = new PaddedBufferedBlockCipher(                                    new CBCBlockCipher(new DESedeEngine()));
    // * The input and output streams are currently set up
         * appropriately, and the key bytes are ready to be
         * used.
         *
    // if (encrypt)        {
            performEncrypt(key);
        }
    else        {
            performDecrypt(key);
        }
    // after processing clean up the files
    the files        try        {
            in.close();
            out.flush();
            out.close();
        }
    catch (IOException closing)        {
            // -DM stderr.print
            stderr.println("exception closing resources: " + closing.getMessage());
        }
    }

    public func performEncrypt(key: Array<Int8>) {
    // initialise the cipher with the key bytes, for encryption
    cryption        cipher.init(true, new KeyParameter(key))
    // * Create some temporary byte arrays for use in
         * encryption, make them a reasonable size so that
         * we don't spend forever reading small chunks from
         * a file.
         *
         * There is no particular reason for using getBlockSize()
         * to determine the size of the input chunk.  It just
         * was a convenient number for the example.
    // int inBlockSize = cipher.getBlockSize() * 5;
    // e() * 5;
    let inBlockSize: Int64 = 47
    let outBlockSize: Int64 = cipher.getOutputSize(inBlockSize)
    let inblock: Array<Int8> = Array<Int8>(inBlockSize)
    let outblock: Array<Int8> = Array<Int8>(outBlockSize)
    // * now, read the file, and output the chunks
    // try        {
            int inL;
            int outL;
            byte[] rv = null;
            while ((inL=in.read(inblock, 0, inBlockSize)) > 0)
            {
                outL = cipher.processBytes(inblock, 0, inL, outblock, 0);
                /*
                 * Before we write anything out, we need to make sure
                 * that we've got something to write out. 
                 */
                if (outL > 0)
                {
                    rv = Hex.encode(outblock, 0, outL);
                    out.write(rv, 0, rv.length);
                    out.write('\n');
                }
            }

            try
            {
                /*
                 * Now, process the bytes that are still buffered
                 * within the cipher.
                 */
                outL = cipher.doFinal(outblock, 0);
                if (outL > 0)
                {
                    rv = Hex.encode(outblock, 0, outL);
                    out.write(rv, 0, rv.length);
                    out.write('\n');
                }
            }
            catch (CryptoException ce)
            {

            }
        }
        catch (IOException ioeread)
        {
            ioeread.printStackTrace();
        }
    }

    public func performDecrypt(key: Array<Int8>) {
    // initialise the cipher for decryption
    cryption        cipher.init(false, new KeyParameter(key))
    // * As the decryption is from our preformatted file,
         * and we know that it's a hex encoded format, then
         * we wrap the InputStream with a BufferedReader
         * so that we can read it easily.
    // BufferedReader br = new BufferedReader(new InputStreamReader(in));
    // * now, read the file, and output the chunks
    // try        {
            int outL;
            byte[] inblock = null;
            byte[] outblock = null;
            String rv = null;
            while ((rv = br.readLine()) != null)
            {
                inblock = Hex.decode(rv);
                outblock = new byte[cipher.getOutputSize(inblock.length)];

                outL = cipher.processBytes(inblock, 0, inblock.length, 
                                            outblock, 0);
                /*
                 * Before we write anything out, we need to make sure
                 * that we've got something to write out. 
                 */
                if (outL > 0)
                {
                    out.write(outblock, 0, outL);
                }
            }

            try
            {
                /*
                 * Now, process the bytes that are still buffered
                 * within the cipher.
                 */
                outL = cipher.doFinal(outblock, 0);
                if (outL > 0)
                {
                    out.write(outblock, 0, outL);
                }
            }
            catch (CryptoException ce)
            {

            }
        }
        catch (IOException ioeread)
        {
            ioeread.printStackTrace();
        }
    }

}