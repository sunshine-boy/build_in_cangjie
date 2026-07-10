// Dump.cj — 自动翻译
// 源: org.bouncycastle.asn1.examples.Dump
// 模块: bouncycastle::asn1::examples

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::util::ASN1Dump
use std::io

class Dump {

    static public func main(args[]: String) {
    if (args.size < 1)        {
            // -DM stdout.println
            stdout.println("usage: Dump [-v] filename");
            // -DM System.exit
            System.exit(1) {
    }
    let verbose: Bool = false
    let argsPos: Int64 = 0
    if (args.size > 1)        {
            verbose = "-v".equals(args[argsPos++]) {
    }
    let fIn: FileInputStream = FileInputStream(args[argsPos++])
    try        {
            ASN1InputStream bIn = new ASN1InputStream(fIn);

            Object obj;
            while ((obj = bIn.readObject()) != null)
            {
                // -DM stdout.println
                stdout.println(ASN1Dump.dumpAsString(obj, verbose));
            }
        }
    finally        {
            fIn.close();
        }
    }

}