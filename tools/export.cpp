/*
 * Copyright 2026 Arm Limited. All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * This file is part of Tarmac Trace Utilities
 */

/*
 * tarmac-export writes a trace as a stream of JSON lines, one per
 * event, in the format named by SCHEMA below. See the "tarmac-export"
 * section of doc/index.rst for the format.
 */

#include "libtarmac/argparse.hh"
#include "libtarmac/index.hh"
#include "libtarmac/intl.hh"
#include "libtarmac/parser.hh"
#include "libtarmac/registers.hh"
#include "libtarmac/reporter.hh"
#include "libtarmac/tarmacutil.hh"

#include <cctype>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

using std::string;
using std::vector;

static const char SCHEMA[] = "tarmac-events/0";

std::unique_ptr<Reporter> reporter = make_cli_reporter();

static string json_string(const string &s)
{
    string out = "\"";
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out += (char)c;
            }
        }
    }
    out += "\"";
    return out;
}

// Format a value as a JSON string "0x..." with at least 'digits' hex
// digits.
static string json_hex(unsigned long long value, unsigned digits)
{
    char buf[40];
    snprintf(buf, sizeof(buf), "\"0x%0*llx\"", (int)digits, value);
    return buf;
}

// Trim the ends of a string and turn each run of whitespace inside it
// into one space.
static string collapse_whitespace(const string &s)
{
    string out;
    bool pending_space = false;
    for (unsigned char c : s) {
        if (isspace(c)) {
            pending_space = !out.empty();
        } else {
            if (pending_space)
                out += ' ';
            pending_space = false;
            out += (char)c;
        }
    }
    return out;
}

// Remove the symbol annotation that some trace producers put after the
// disassembly, such as "<main\t/src/main.c:12+0x4>" or "<memcpy+0x8>".
// We take a final '<' preceded by whitespace as the start of one if
// its closing '>' ends the line, or if there is no closing '>' because
// the trace was cut off mid-line.
static string strip_annotation(const string &dis)
{
    size_t lt = dis.rfind('<');
    if (lt == string::npos || lt == 0 || !isspace((unsigned char)dis[lt - 1]))
        return dis;
    size_t gt = dis.find('>', lt);
    if (gt != string::npos &&
        dis.find_first_not_of(" \t", gt + 1) != string::npos)
        return dis;
    return dis.substr(0, lt);
}

class Exporter : public ParseReceiver {
    const IndexNavigator &IN;
    std::shared_ptr<Image> image;
    uint64_t load_offset;
    std::ostream &os;

    // The trace line being parsed, its 1-based line number, and the
    // call depth of the index node it belongs to.
    const string *line = nullptr;
    unsigned lineno = 0;
    unsigned depth = 0;

    // Where the event type ("ES", "EXC", "BR" and so on) starts in
    // 'line', taken from the parser's highlighting.
    size_t event_start = string::npos;

    void prefix(const char *kind, Time t)
    {
        os << "{\"k\":\"" << kind << "\",\"t\":" << t << ",\"l\":" << lineno;
    }

    string function_name(Addr pc, ISet iset) const
    {
        if (!image)
            return "null";
        // Look the address up with bit 0 set for Thumb code, as the
        // indexer does. A Thumb function's symbol has bit 0 set, so
        // without this the first instruction of a function would be
        // matched to the symbol before it.
        if (iset == THUMB)
            pc |= 1;
        const Symbol *sym = image->find_symbol(pc - load_offset);
        return sym ? json_string(sym->getName()) : "null";
    }

  public:
    Exporter(const IndexNavigator &IN, std::shared_ptr<Image> image,
             uint64_t load_offset, std::ostream &os)
        : IN(IN), image(image), load_offset(load_offset), os(os)
    {
    }

    void header(const string &trace, const string &image)
    {
        os << "{\"k\":\"hdr\",\"schema\":" << json_string(SCHEMA)
           << ",\"trace\":" << json_string(trace) << ",\"image\":"
           << (image.empty() ? string("null") : json_string(image)) << "}\n";
    }

    void set_line(const string &l, unsigned n, unsigned d)
    {
        line = &l;
        lineno = n;
        depth = d;
        event_start = string::npos;
    }

    void highlight(size_t start, size_t, HighlightClass hc) override
    {
        if (hc == HL_EVENT && line && start < line->size())
            event_start = start;
    }

    void got_event(InstructionEvent &ev) override
    {
        prefix("i", ev.time);
        os << ",\"pc\":" << json_hex(ev.pc, 8) << ",\"op\":";
        if (ev.effect == IE_FETCHFAIL)
            os << "null";
        else
            os << json_hex(ev.instruction, ev.width / 4);
        os << ",\"x\":" << (ev.effect == IE_EXECUTED ? "true" : "false")
           << ",\"d\":" << depth << ",\"fn\":" << function_name(ev.pc, ev.iset)
           << ",\"dis\":"
           << json_string(collapse_whitespace(strip_annotation(ev.disassembly)))
           << "}\n";
    }

    void got_event(RegisterEvent &ev) override
    {
        // ev.bytes holds the register least significant byte first.
        string name = reg_name(ev.reg);
        for (char &c : name)
            c = tolower((unsigned char)c);
        string value = "\"0x";
        for (size_t i = ev.bytes.size(); i-- > 0;) {
            char buf[4];
            snprintf(buf, sizeof(buf), "%02x", (unsigned)ev.bytes[i]);
            value += buf;
        }
        value += "\"";
        prefix("r", ev.time);
        os << ",\"reg\":" << json_string(name) << ",\"v\":" << value << "}\n";
    }

    void got_event(MemoryEvent &ev) override
    {
        prefix("m", ev.time);
        os << ",\"rw\":\"" << (ev.read ? "r" : "w") << "\",\"a\":"
           << json_hex(ev.addr, 8) << ",\"sz\":" << ev.size << ",\"v\":"
           << (ev.known ? json_hex(ev.contents, ev.size * 2) : string("null"))
           << "}\n";
    }

    void text_event(Time t)
    {
        string text = collapse_whitespace(
            event_start == string::npos ? *line : line->substr(event_start));
        // "ES" only says the line is in ES format, so leave it out.
        if (text.compare(0, 3, "ES ") == 0)
            text = text.substr(3);
        prefix("e", t);
        os << ",\"text\":" << json_string(text) << "}\n";
    }

    void got_event(ExceptionEvent &ev) override { text_event(ev.time); }
    void got_event(TextOnlyEvent &ev) override { text_event(ev.time); }

    void run()
    {
        // One parser for the whole trace, because LD and ST lines can
        // continue on the following line without a timestamp, and the
        // parser carries that over from one line to the next.
        TarmacLineParser parser(IN.index.parseParams(), *this);

        IN.index.seqtree.visit(
            IN.index.seqroot, [&](const SeqOrderPayload &node, OFF_T) {
                vector<string> lines = IN.index.get_trace_lines(node);
                unsigned first =
                    node.trace_file_firstline + IN.index.lineno_offset;
                for (size_t i = 0; i < lines.size(); i++) {
                    set_line(lines[i], first + i, node.call_depth);
                    try {
                        parser.parse(lines[i]);
                    } catch (TarmacParseError err) {
                        // The indexer has already warned about this line.
                    }
                }
            });
    }
};

int main(int argc, char **argv)
{
    gettext_setup(true);

    string outfile;

    Argparse ap("tarmac-export", argc, argv);
    TarmacUtility tu;
    tu.add_options(ap);
    ap.optval({"-o", "--output"}, _("OUTFILE"),
              _("write output to OUTFILE (default: standard output)"),
              [&](const string &s) { outfile = s; });
    ap.parse();
    tu.setup();

    std::ofstream ofs;
    std::ostream *osp = &std::cout;
    if (!outfile.empty()) {
        ofs.open(outfile, std::ios::binary);
        if (!ofs) {
            reporter->errx(1, _("unable to open output file '%s'"),
                           outfile.c_str());
        }
        osp = &ofs;
    }

    std::shared_ptr<Image> image;
    if (!tu.image_filename.empty())
        image = std::make_shared<Image>(tu.image_filename);

    IndexNavigator IN(tu.trace, image, tu.load_offset);
    Exporter ex(IN, image, tu.load_offset, *osp);
    ex.header(tu.trace.tarmac_filename, tu.image_filename);
    ex.run();

    osp->flush();
    return 0;
}
