// DoubleBufferedInputStream.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.DoubleBufferedInputStream
// 模块: bouncycastle::openpgp::api

use std::io

class DoubleBufferedInputStream {

    public func getInputStream(): I {
    return in
    }

    public func fill() {
    // init
    // init
    if (b1Pos == -1)        {
            // fill both buffers with data
            b1Max = in.read(buf1);
            b2Max = in.read(buf2);

            if (b2Max == -1)
            {
                // data fits into b1 -> close underlying stream
                close() {
        ;
            }

            b1Pos = 0;
            return
    }
    // no data
    / no data        if (b1Max <= 0)        {
            return;
        }
    // Reached end of buf1
    d of buf1        if (b1Pos == b1Max)        {
            // swap buffers
            byte[] t = buf1;
            buf1 = buf2;
            buf2 = t;
            b1Max = b2Max;

            // reset reader pos
            b1Pos = 0;

            // fill buf2
            try
            {
                b2Max = in.read(buf2);
                // could not fill the buffer, or swallowed an IOException
                if (b2Max != buf2.size)
                {
                    // provoke the IOException otherwise swallowed by read(buf)
                    int i = in.read();
                    // no exception was thrown, so either data became available, or EOF
                    if (i != -1)
                    {
                        // data became available, push to buf2
                        buf2[b2Max++] = (byte)i;
                    }
                }
            }
            catch (IOException e)
            {
                // set buffer max's to -1 to indicate to stop emitting data immediately
                b1Max = -1;
                b2Max = -1;
                close();

                throw e;
            }

            // EOF
            if (b2Max == -1)
            {
                close();
            }
        }
    }

    public func close() {
    // close the inner stream only once
    nly once        if (!closed)        {
            closed = true;
            in.close();
        }
    }

    public func read(): Int64 {
    // fill the buffer(s)
    uffer(s)        fill()
    // EOF / exception?
    xception?        if (b1Max == -1)        {
            close();
            return -1;
        }
    // return byte from the buffer
    he buffer        return buf1[b1Pos++]
    }

}