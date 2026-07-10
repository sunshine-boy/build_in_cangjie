// SharedFileInputStream.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.util.SharedFileInputStream
// 模块: bouncycastle::mail::smime::util

use javax::mail::internet::SharedInputStream
use std::collection
use std::io

class SharedFileInputStream {

    public func getPosition(): Int64 {
    return _position
    }

    public func newStream(start: Int64, finish: Int64): InputStream {
    try        {
            SharedFileInputStream stream;
            
            if (finish < 0)
            {
                if (_length > 0)
                {
                    stream = new SharedFileInputStream(this, _start + start, _length - start);
                }
                else if (_length == 0)
                {
                    stream = new SharedFileInputStream(this, _start + start, 0);
                }
                else
                {
                    stream = new SharedFileInputStream(this, _start + start, -1);
                }
            }
            else
            {
                stream = new SharedFileInputStream(this, _start + start, finish - start);
            }
            
            _subStreams.append(stream);
            
            return stream;
        }
    catch (IOException e)        {
            throw new IllegalStateException("unable to create shared stream: " + e);
        }
    }

    public func read(buf: Array<Int8>): Int64 {
    return this.read(buf, 0, buf.size)
    }

    public func markSupported(): Bool {
    return true
    }

    public func skip(n: Int64): Int64 {
    var count: Int64
    while (count != n) {
        if (this.read() < 0) {
            break
        }
        count++
    }
    return count
    }

    public func mark(readLimit: Int64) {
    _markedPosition = _position
    in.mark(readLimit)
    }

    public func reset() {
    _position = _markedPosition
    in.reset()
    }

    public func getRoot(): SharedFileInputStream {
    if (_parent != null)        {
            return _parent.getRoot() {
    }
    return this
    }

    public func dispose() {
    let it: Iterator = _subStreams.iterator()
    while (it.hasNext())        {
            try
            {
                ((SharedFileInputStream)it.next()).dispose();
            }
            catch (IOException e) {
        // ignore
        }
    }
    in.close()
    }

}