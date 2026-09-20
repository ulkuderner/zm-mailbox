/*
 * ***** BEGIN LICENSE BLOCK *****
 * Zimbra Collaboration Suite Server
 * Copyright (C) 2007, 2008, 2009, 2010, 2013, 2014, 2016 Synacor, Inc.
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free Software Foundation,
 * version 2 of the License.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
 * without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
 * See the GNU General Public License for more details.
 * You should have received a copy of the GNU General Public License along with this program.
 * If not, see <https://www.gnu.org/licenses/>.
 * ***** END LICENSE BLOCK *****
 */
package com.zimbra.cs.lmtpserver;

import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.util.LinkedList;

/**
 * Wraps an <tt>InputStream</tt> and reads an LMTP message
 * from the current position in the stream according to the
 * rules specified in RFC 2821:
 * 
 * <ul>
 *   <li>If <tt>CRLF.CRLF</tt> is encountered, returns everything
 *     up to the first <tt>CRLF</tt>, strips the trailing <tt>.CRLF</tt>
 *     and stops reading.</li>
 *   <li>If <tt>CRLF.</tt> is encountered without a trailing <tt>CRLF</tt>,
 *     removes the <tt>.</tt> from the stream (transparency, section 4.5.2)</li>
 * </ul>
 * 
 * The transparency implementation allows a user-entered line
 * that begins with a dot.<p>
 *
 * @throws IOException if <tt>EOF</tt> is encountered before <tt>CRLF.CRLF</tt>
 * or there's an error reading from the stream.
 * @author bburtin
 */
public class LmtpMessageInputStream extends InputStream {

    private static final int CR = 13;
    private static final int LF = 10;
    private static final int CHUNK = 8192;

    private PushbackInputStream mIn;
    private int mMessageSize = 0;
    private boolean mDone = false;
    private LinkedList<Integer> mPrefix;
    
    // Default mGotCR and mGotLF to true.  The <CRLF> after the DATA command applies, according
    // to section 4.1.1.4 of RFC 2821.
    
    /**
     * <tt>true</tt> if the last character was <tt>CR</tt> or
     * the last two characters were <tt>CRLF</tt>.
     */
    private boolean mGotCR = true;
    
    /**
     * <tt>true</tt> if the last two characters were <tt>CRLF</tt>.
     */
    private boolean mGotLF = true;
    
    public LmtpMessageInputStream(InputStream in, String prefix) {
        mIn = new PushbackInputStream(in, CHUNK); // block reads may push back up to a whole chunk
        
        if (prefix != null) {
            mPrefix = new LinkedList<Integer>();
            byte[] bytes = prefix.getBytes();
            for (byte b : bytes) {
                mPrefix.add((int) b);
            }
            mMessageSize = bytes.length;
        }
    }
    
    public int getMessageSize() {
        return mMessageSize;
    }

    @Override
    public int available() throws IOException {
        if (mDone) {
            return 0;
        }
        return mIn.available();
    }
    
    @Override
    public int read() throws IOException {
        if (mDone) {
            return -1;
        }
        
        // Return data from the prefix if it's available.
        if (mPrefix != null) {
            if (mPrefix.size() > 0) {
                return mPrefix.remove();
            } else {
                mPrefix = null;
            }
        }
        
        // Read the next character.
        int c = mIn.read();
        if (c == -1) {
            mDone = true;
            throw new IOException("End of stream encountered when looking for <CR><LF>.<CR><LF>");
        }
        
        if (c == CR) {
            mGotCR = true;
            mGotLF = false;
            mMessageSize++;
            return c;
        }
        if (c == LF) {
            if (mGotCR) {
                mGotLF = true;
            }
            mMessageSize++;
            return c;
        }
        if (!(mGotCR && mGotLF)) {
            mGotCR = false;
            mGotLF = false;
            mMessageSize++;
            return c;
        }
        
        // Got '<CRLF>'.
        if (c != '.') {
            mGotCR = false;
            mGotLF = false;
            mMessageSize++;
            return c;
        }
        
        // Got '<CRLF>.'.
        c = mIn.read();
        if (c == -1) {
            mDone = true;
            throw new IOException("End of stream encountered after '.' when looking for '<CR><LF>'");
        }
        if (c != CR) {
            // Strip the dot and return the next character (transparency).
            mGotCR = false;
            mGotLF = false;
            mMessageSize++;
            return c;
        }
        
        // Got '<CRLF>.<CR>'.
        c = mIn.read();
        if (c == -1) {
            mDone = true;
            throw new IOException("End of stream encountered after '<CR><LF>.<CR>' when looking for '<LF>'");
        }
        if (c != LF) {
            // Edge case: '<CRLF>.<CR>' followed by something other than LF.
            mIn.unread(c);
            mGotCR = true;
            mGotLF = false;
            mMessageSize++;
            return CR;
        }
        
        // Got '<CRLF>.<CRLF>'
        mDone = true;
        return -1;
    }

    /**
     * Does what {@link super#read(byte[], int, int)} does except that IOException thrown by
     * {@link super#read()} is never caught.
     *
     * @param b
     * @param off
     * @param len
     * @return
     * @throws IOException
     * @see super#read(byte[], int, int)
     */
    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        if (b == null) {
            throw new NullPointerException();
        } else if (off < 0 || len < 0 || len > b.length - off) {
            throw new IndexOutOfBoundsException();
        } else if (len == 0) {
            return 0;
        }

        if (mPrefix == null && !mDone) {
            int n = readBlock(b, off, len);
            if (n != 0) {
                return n;
            }
            // 0: chunk ended inside a "<CRLF>." lookahead; fall through to the byte loop for progress
        }

        int c = read();
        if (c == -1) {
            return -1;
        }
        b[off] = (byte) c;

        int i = 1;
        for (; i < len; i++) {
            c = read();
            if (c == -1) {
                break;
            }
            b[off + i] = (byte) c;
        }
        return i;
    }

    /**
     * Block version of {@link #read()}: reads one chunk from the underlying stream and applies the
     * same state machine (mGotCR/mGotLF/mMessageSize) byte by byte, but copies straight into b.
     * The only construct that needs lookahead is "<CRLF>." (dot transparency / end of message);
     * when the chunk ends inside it, the unprocessed tail is pushed back and the caller falls back
     * to {@link #read()}, which handles EOF-in-the-middle exactly as before.
     *
     * @return bytes copied (>0), -1 at end of message, or 0 if nothing could be decided from this chunk
     *
     * Test: input "a\r\n.b\r\n..\r\n.\r\nX" -> reads "a\r\nb\r\n.\r\n" then -1, "X" is left in the
     * underlying stream; input "a\r\n.\r" then EOF -> IOException; same results for any chunk size.
     */
    private int readBlock(byte[] b, int off, int len) throws IOException {
        byte[] buf = new byte[Math.min(len, CHUNK)];
        int n = mIn.read(buf, 0, buf.length);
        if (n == -1) {
            mDone = true;
            throw new IOException("End of stream encountered when looking for <CR><LF>.<CR><LF>");
        }
        int out = 0;
        int i = 0;
        while (i < n) {
            int c = buf[i] & 0xff;
            if (c == CR) {
                mGotCR = true;
                mGotLF = false;
            } else if (c == LF) {
                if (mGotCR) {
                    mGotLF = true;
                }
            } else if (!(mGotCR && mGotLF) || c != '.') {
                mGotCR = false;
                mGotLF = false;
            } else {
                // Got '<CRLF>.' - need the next two bytes
                if (i + 2 >= n) {
                    mIn.unread(buf, i, n - i);
                    break;
                }
                int c1 = buf[i + 1] & 0xff;
                if (c1 != CR) {
                    // Strip the dot and return the next character (transparency).
                    mGotCR = false;
                    mGotLF = false;
                    mMessageSize++;
                    b[off + out++] = (byte) c1;
                    i += 2;
                    continue;
                }
                int c2 = buf[i + 2] & 0xff;
                if (c2 != LF) {
                    // Edge case: '<CRLF>.<CR>' followed by something other than LF.
                    mGotCR = true;
                    mGotLF = false;
                    mMessageSize++;
                    b[off + out++] = (byte) CR;
                    i += 2; // c2 is processed on the next pass
                    continue;
                }
                // Got '<CRLF>.<CRLF>'
                mDone = true;
                if (i + 3 < n) {
                    mIn.unread(buf, i + 3, n - (i + 3));
                }
                return out > 0 ? out : -1;
            }
            mMessageSize++;
            b[off + out++] = (byte) c;
            i++;
        }
        return out;
    }
}
