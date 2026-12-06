-- machome protect (2.9.0, owner's picks from the Firewalla comparison, 2026-11-27). All opt-in, main router only:
--   1 known-bad addresses: daily free lists (Spamhaus DROP + FireHOL level 1, private/reserved ranges removed)
--     blocked by the router's own firewall, both directions; an alert when a device here tries to reach one
--   2 hold new devices: a device the router has never seen gets no internet until approved in the Home tab
--   3 live connections: who each device is talking to (conntrack + AdGuard names + countries), nothing stored
--   5 country blocking: chosen countries (ipdeny.com lists), incoming only or both ways
-- Firewall: fw3 routers (OpenWrt 21, e.g. Brume 3) use ipset + an iptables chain hooked into INPUT/FORWARD;
-- fw4 routers (OpenWrt 23) get their own nftables table "inet machome_prot". Both are removed completely when off.
-- Lists live in RAM (/tmp) and are downloaded again after a restart, so nothing wears the flash.
--   lua protect.lua apply     download what's missing/old, then (re)load the firewall rules   (background job)
--   lua protect.lua geodb     build the country lookup used by the Connections card            (background job)
--   lua protect.lua off       remove every rule and set (Undo)
local cjson = require "cjson"
local P = {}
local EDIR, DIR = "/etc/machome", "/tmp/machome"
local CFG = EDIR .. "/protect.json"
local LD = DIR .. "/protect"
local ST = DIR .. "/protect_state.json"
local PID = DIR .. "/protect_job.pid"
local UA = "RouterHome-protect"
local TI_SRC = {
    { id = "SPHS", name = "Spamhaus DROP", url = "https://www.spamhaus.org/drop/drop_v4.json", json = true },
    { id = "FHL1", name = "FireHOL level 1", url = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset" },
}
local GEO_URL = "https://www.ipdeny.com/ipblocks/data/aggregated/%s-aggregated.zone"
local GEODB_URL = "https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz"
local REC = 27   -- fixed-width lookup records: "%010.0f %010.0f %-4s\n"

local function readf(p) local f = io.open(p, "r"); if not f then return nil end; local s = f:read("*a"); f:close(); return s end
local function writef(p, s) local f = io.open(p .. ".tmp", "w"); if not f then return false end; f:write(s); f:close(); return os.rename(p .. ".tmp", p) end
local function sh(c) local p = io.popen(c .. " 2>/dev/null"); if not p then return "" end; local s = p:read("*a") or ""; p:close(); return s end
local function run(c) return os.execute(c .. " >/dev/null 2>&1") == 0 end
local function trim(s) return ((s or ""):gsub("^%s+", ""):gsub("%s+$", "")) end
local function jread(p, def) local s = readf(p); if not s or s == "" then return def end; local ok, v = pcall(cjson.decode, s); return (ok and type(v) == "table") and v or def end
local function q(s) return "'" .. tostring(s):gsub("'", "'\\''") .. "'" end
local function log(m) os.execute("logger -t machome " .. q("protect: " .. m)) end

-- ---------------------------------------------------------------- settings
function P.cfg()
    local c = jread(CFG, {})
    local ti, geo, qu = type(c.ti) == "table" and c.ti or {}, type(c.geo) == "table" and c.geo or {}, type(c.quar) == "table" and c.quar or {}
    local cc = {}; for _, x in ipairs(type(geo.cc) == "table" and geo.cc or {}) do x = tostring(x):lower(); if x:match("^%l%l$") then cc[#cc + 1] = x end end
    local allow = {}; for _, x in ipairs(type(ti.allow) == "table" and ti.allow or {}) do if tostring(x):match("^%d+%.%d+%.%d+%.%d+/?%d*$") then allow[#allow + 1] = tostring(x) end end
    local w = type(c.watch) == "table" and c.watch or {}
    return {
        -- router watch (beta.3): on unless switched off (read-only); dnsfix = opt-in DNS redirect to AdGuard
        watch = { on = w.on ~= false, dnsfix = w.dnsfix == true },
        ti = { on = ti.on == true, allow = allow },
        geo = { on = geo.on == true and #cc > 0, cc = cc, dir = geo.dir == "both" and "both" or "in", each = geo.each == true },
        quar = { on = qu.on == true, guest_ok = qu.guest_ok ~= false, held = type(qu.held) == "table" and qu.held or {} },
        summary = c.summary == true,
    }
end
function P.save_cfg(c) os.execute("mkdir -p " .. EDIR); writef(CFG, cjson.encode(c)); os.execute("chmod 600 " .. CFG) end
local function st_load() return jread(ST, {}) end
local function st_save(s) os.execute("mkdir -p " .. DIR); writef(ST, cjson.encode(s)) end

function P.is_ap() return trim(sh("uci -q get glconfig.general.mode")) == "ap" end

-- ---------------------------------------------------------------- addresses
local function ip2n(s)
    local a, b, c, d = tostring(s or ""):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if not a or a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return ((a * 256 + b) * 256 + c) * 256 + d
end
P.ip2n = ip2n
-- private, shared, loopback, link-local, multicast and reserved ranges must never be blocked (FireHOL level 1
-- contains them on purpose for its own use; blocking 192.168.0.0/16 would cut the router off from the LAN)
local RESERVED = { { "0.0.0.0", 8 }, { "10.0.0.0", 8 }, { "100.64.0.0", 10 }, { "127.0.0.0", 8 }, { "169.254.0.0", 16 },
    { "172.16.0.0", 12 }, { "192.0.0.0", 24 }, { "192.0.2.0", 24 }, { "192.168.0.0", 16 }, { "198.18.0.0", 15 },
    { "198.51.100.0", 24 }, { "203.0.113.0", 24 }, { "224.0.0.0", 3 } }
local RES = {}; for _, r in ipairs(RESERVED) do local s = ip2n(r[1]); RES[#RES + 1] = { s, s + 2 ^ (32 - r[2]) - 1 } end
local function cidr(s)
    local ip, n = tostring(s or ""):match("^(%d+%.%d+%.%d+%.%d+)/?(%d*)$")
    local a = ip2n(ip); n = tonumber(n ~= "" and n or 32)
    if not a or not n or n < 8 or n > 32 then return nil end
    local size = 2 ^ (32 - n); local st = a - a % size
    return st, st + size - 1, n
end
local function reserved(s, e) for _, r in ipairs(RES) do if s <= r[2] and e >= r[1] then return true end end; return false end
function P.is_private(ip) local n = ip2n(ip); return n == nil or reserved(n, n) end

-- binary search in a sorted fixed-width record file ("start end tag")
local function lookup(file, ip)
    local n = ip2n(ip); if not n then return nil end
    local f = io.open(file, "r"); if not f then return nil end
    local size = f:seek("end"); local lo, hi = 0, math.floor(size / REC) - 1; local hit
    while lo <= hi do
        local mid = math.floor((lo + hi) / 2); f:seek("set", mid * REC)
        local line = f:read("*l") or ""; local s, e, tag = line:match("^(%d+) (%d+) (%S+)")
        s, e = tonumber(s), tonumber(e)
        if not s then break end
        if n < s then hi = mid - 1 elseif n > e then lo = mid + 1 else hit = tag; break end
    end
    f:close(); return hit
end
function P.country(ip) return lookup(LD .. "/geodb.txt", ip) end
function P.bad(ip) return lookup(LD .. "/tidb.txt", ip) end

-- ---------------------------------------------------------------- downloads
local function fetch(url, out)
    local code = trim(sh("curl -s -L -m 60 -A " .. UA .. " -o " .. q(out) .. " -w '%{http_code}' " .. q(url)))
    return code == "200"
end
-- known-bad lists -> LD/ti.txt (one CIDR per line) + LD/tidb.txt (sorted lookup with the list's name)
function P.fetch_ti()
    os.execute("mkdir -p " .. LD)
    local recs, seen, per = {}, {}, {}
    for _, src in ipairs(TI_SRC) do
        local tmp = LD .. "/dl-" .. src.id
        if fetch(src.url, tmp) then
            local n = 0
            for line in (readf(tmp) or ""):gmatch("[^\n]+") do
                local c = src.json and line:match('"cidr"%s*:%s*"([%d%./]+)"') or (not line:match("^%s*#") and line:match("^%s*([%d%./]+)"))
                local s, e, bits = cidr(c)
                if s and not reserved(s, e) then
                    n = n + 1
                    local key = s .. "/" .. bits
                    if not seen[key] then seen[key] = true; recs[#recs + 1] = { s, e, src.id, bits } end
                end
            end
            per[src.id] = n
        end
        os.remove(tmp)
    end
    if #recs < 500 then return nil, "the lists couldn't be downloaded (got " .. #recs .. " addresses)" end
    table.sort(recs, function(a, b) return a[1] < b[1] end)
    local plain, db = {}, {}
    for _, r in ipairs(recs) do
        local a = r[1]; plain[#plain + 1] = string.format("%d.%d.%d.%d/%d", math.floor(a / 16777216) % 256, math.floor(a / 65536) % 256, math.floor(a / 256) % 256, a % 256, r[4])
        db[#db + 1] = string.format("%010.0f %010.0f %-4s", r[1], r[2], r[3])
    end
    writef(LD .. "/ti.txt", table.concat(plain, "\n") .. "\n")
    writef(LD .. "/tidb.txt", table.concat(db, "\n") .. "\n")
    -- how many single addresses the ranges cover (overlaps counted once), for the Security card
    local addrs, ce = 0, -1
    for _, r in ipairs(recs) do
        local s0, e0 = r[1], r[2]
        if e0 > ce then addrs = addrs + (e0 - math.max(s0, ce + 1) + 1); ce = e0 end
    end
    local s = st_load(); s.ti = { t = os.time(), n = #recs, per = per, addrs = addrs }; st_save(s)
    return #recs
end
-- one aggregated list per chosen country -> LD/geo-<cc>.txt
function P.fetch_geo(cc)
    os.execute("mkdir -p " .. LD)
    local tmp = LD .. "/dl-geo"
    if not fetch(string.format(GEO_URL, cc), tmp) then os.remove(tmp); return nil end
    local out, n = {}, 0
    for line in (readf(tmp) or ""):gmatch("[^\n]+") do
        local s, e, bits = cidr(trim(line))
        if s and not reserved(s, e) then n = n + 1; out[#out + 1] = trim(line) end
    end
    os.remove(tmp)
    if n < 1 then return nil end
    writef(LD .. "/geo-" .. cc .. ".txt", table.concat(out, "\n") .. "\n")
    return n
end
-- the whole world's country ranges as a sorted lookup file (awk + sort do the heavy lifting, not Lua)
function P.build_geodb()
    os.execute("mkdir -p " .. LD .. "/gz")
    if not fetch(GEODB_URL, LD .. "/all.tgz") then os.remove(LD .. "/all.tgz"); return nil, "download failed" end
    if not run("tar xzf " .. LD .. "/all.tgz -C " .. LD .. "/gz") then return nil, "unpack failed" end
    os.remove(LD .. "/all.tgz")
    local awk = [[awk -v cc="$c" '/^[0-9]/ { split($1, a, "/"); split(a[1], o, "."); s = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; printf "%010.0f %010.0f %-4s\n", s, s + 2 ^ (32 - a[2]) - 1, cc }' "$f"]]
    os.execute("cd " .. LD .. "/gz && for f in *.zone; do c=$(basename \"$f\" .zone); [ ${#c} = 2 ] && " .. awk .. "; done > " .. LD .. "/geodb.raw 2>/dev/null")
    os.execute("sort " .. LD .. "/geodb.raw > " .. LD .. "/geodb.txt.tmp && mv " .. LD .. "/geodb.txt.tmp " .. LD .. "/geodb.txt; rm -rf " .. LD .. "/geodb.raw " .. LD .. "/gz")
    local f = io.open(LD .. "/geodb.txt", "r"); local size = f and f:seek("end") or 0; if f then f:close() end
    local s = st_load(); s.geodb = { t = os.time(), n = math.floor(size / REC) }; st_save(s)
    return math.floor(size / REC)
end

-- ---------------------------------------------------------------- firewall
function P.backend()
    if sh("nft list tables"):find("inet fw4", 1, true) then return "nft" end
    if sh("command -v ipset") ~= "" and sh("command -v iptables") ~= "" then return "ipt" end
    return nil
end
local function lines(file) local t = {}; for l in (readf(file) or ""):gmatch("[^\n]+") do t[#t + 1] = l end; return t end
local function want_sets(c)
    local ti = c.ti.on and lines(LD .. "/ti.txt") or {}
    local geo = {}
    if c.geo.on then for _, cc in ipairs(c.geo.cc) do for _, l in ipairs(lines(LD .. "/geo-" .. cc .. ".txt")) do geo[#geo + 1] = l end end end
    return ti, geo, c.ti.allow
end

local function ipt_remove()
    for _, ch in ipairs({ { "FORWARD", "MH_PROT_FWD" }, { "INPUT", "MH_PROT_IN" } }) do
        while run("iptables -D " .. ch[1] .. " -j " .. ch[2]) do end
        run("iptables -F " .. ch[2])
    end
    for _, ch in ipairs({ "MH_TI_OUT", "MH_GEO_OUT", "MH_TI_IN", "MH_GEO_IN" }) do run("iptables -F " .. ch) end
    for _, ch in ipairs({ "MH_PROT_FWD", "MH_PROT_IN", "MH_TI_OUT", "MH_GEO_OUT", "MH_TI_IN", "MH_GEO_IN" }) do run("iptables -X " .. ch) end
    for _, s in ipairs({ "mh_ti", "mh_geo", "mh_allow", "mh_hti_in", "mh_hti_out", "mh_hgeo_in", "mh_hgeo_out" }) do run("ipset destroy " .. s) end
end
-- 2.9.0 (owner: "top 5 blocked"): the blocklists keep a counter per entry (ipset "counters"), and every blocked
-- connection looks each list up exactly once (rules ordered so: conntrack state before the country set; outgoing
-- hits jump to their own chain for the log + drop), so the per-entry numbers are real blocks, not double counts.
local function ipt_apply(c)
    local ti, geo, allow = want_sets(c)
    -- a set made by an older version (no per-entry counters) can't be swapped with a new one: start clean once
    if sh("ipset list -t mh_ti"):find("Name", 1, true) and not sh("ipset list -t mh_ti"):find("counters", 1, true) then ipt_remove() end
    -- fill new sets, then swap them in (atomic: no moment without protection while a list updates)
    local r = {}
    local function set(name, items, max, counters)
        local opt = " hash:net family inet maxelem " .. max .. (counters and " counters" or "") .. " -exist"
        r[#r + 1] = "create " .. name .. opt
        r[#r + 1] = "create " .. name .. "_n" .. opt
        r[#r + 1] = "flush " .. name .. "_n"
        for _, x in ipairs(items) do r[#r + 1] = "add " .. name .. "_n " .. x .. " -exist" end
        r[#r + 1] = "swap " .. name .. "_n " .. name; r[#r + 1] = "destroy " .. name .. "_n"
    end
    set("mh_ti", ti, 131072, true); set("mh_geo", geo, 1048576, true); set("mh_allow", allow, 4096, false)
    writef(LD .. "/ipset.rules", table.concat(r, "\n") .. "\n")
    if not run("ipset restore -f " .. LD .. "/ipset.rules") then return false, "ipset refused the lists" end
    os.remove(LD .. "/ipset.rules")
    -- per-direction hit lists (owner: top 5 split into "your devices tried to reach" / "tried to reach you"): each
    -- blocked address is added to its direction's list, and the next rule's lookup bumps that address's counter
    local h = {}
    for _, n in ipairs({ "mh_hti_in", "mh_hti_out", "mh_hgeo_in", "mh_hgeo_out" }) do h[#h + 1] = "create " .. n .. " hash:ip family inet maxelem 65536 timeout 7200 counters -exist" end
    writef(LD .. "/ipset.hits", table.concat(h, "\n") .. "\n")
    if not run("ipset restore -f " .. LD .. "/ipset.hits") then
        -- made by an earlier build with other options: start those lists again
        for _, n in ipairs({ "mh_hti_in", "mh_hti_out", "mh_hgeo_in", "mh_hgeo_out" }) do run("ipset destroy " .. n) end
        run("ipset restore -f " .. LD .. "/ipset.hits")
    end
    os.remove(LD .. "/ipset.hits")
    local cmds = {}
    local function A(ch, rule) cmds[#cmds + 1] = "iptables -A " .. ch .. " " .. rule end
    -- add only when missing (re-adding resets the counter), then count; tested on the Brume: a new address starts at
    -- 1 from the add, so the reader (P.entry_hits) takes 1 off
    local function count(ch, set, dir) A(ch, "-m set ! --match-set " .. set .. " " .. dir .. " ! --update-counters -j SET --add-set " .. set .. " " .. dir); A(ch, "-m set --match-set " .. set .. " " .. dir) end
    for _, ch in ipairs({ "MH_PROT_FWD", "MH_PROT_IN", "MH_TI_OUT", "MH_GEO_OUT", "MH_TI_IN", "MH_GEO_IN" }) do cmds[#cmds + 1] = "iptables -N " .. ch .. " 2>/dev/null; iptables -F " .. ch end
    count("MH_TI_OUT", "mh_hti_out", "dst")
    A("MH_TI_OUT", "-m limit --limit 20/min --limit-burst 10 -j LOG --log-prefix 'MHPROT TI OUT: ' --log-level 4")
    A("MH_TI_OUT", "-m comment --comment mh:ti_out -j DROP")
    count("MH_GEO_OUT", "mh_hgeo_out", "dst")
    -- always logged now (owner: "which device?" for outgoing country blocks); alerts still only with "alert each time"
    A("MH_GEO_OUT", "-m limit --limit 20/min --limit-burst 10 -j LOG --log-prefix 'MHPROT GEO OUT: ' --log-level 4")
    A("MH_GEO_OUT", "-m comment --comment mh:geo_out -j DROP")
    count("MH_TI_IN", "mh_hti_in", "src"); A("MH_TI_IN", "-m comment --comment mh:ti_in -j DROP")
    count("MH_GEO_IN", "mh_hgeo_in", "src"); A("MH_GEO_IN", "-m comment --comment mh:geo_in -j DROP")
    A("MH_PROT_FWD", "-m set --match-set mh_allow dst -j RETURN"); A("MH_PROT_FWD", "-m set --match-set mh_allow src -j RETURN")
    A("MH_PROT_IN", "-m set --match-set mh_allow src -j RETURN")
    if c.ti.on then
        A("MH_PROT_FWD", "-m set --match-set mh_ti dst -j MH_TI_OUT")
        A("MH_PROT_FWD", "-m set --match-set mh_ti src -j MH_TI_IN")
        A("MH_PROT_IN", "-m set --match-set mh_ti src -j MH_TI_IN")
    end
    if c.geo.on then
        A("MH_PROT_FWD", "-m conntrack --ctstate NEW -m set --match-set mh_geo src -j MH_GEO_IN")
        A("MH_PROT_IN", "-m conntrack --ctstate NEW -m set --match-set mh_geo src -j MH_GEO_IN")
        if c.geo.dir == "both" then A("MH_PROT_FWD", "-m set --match-set mh_geo dst -j MH_GEO_OUT") end
    end
    -- every new connection that got through (owner: Firewalla-style "connections in 24 h / blocked %"): count only
    A("MH_PROT_FWD", "-m conntrack --ctstate NEW -m comment --comment mh:all_new")
    A("MH_PROT_IN", "-m conntrack --ctstate NEW -m comment --comment mh:all_new")
    cmds[#cmds + 1] = "iptables -C FORWARD -j MH_PROT_FWD 2>/dev/null || iptables -I FORWARD 1 -j MH_PROT_FWD"
    cmds[#cmds + 1] = "iptables -C INPUT -j MH_PROT_IN 2>/dev/null || iptables -I INPUT 1 -j MH_PROT_IN"
    for _, cmd in ipairs(cmds) do os.execute(cmd .. " >/dev/null 2>&1") end
    if not run("iptables -C FORWARD -j MH_PROT_FWD") then return false, "the firewall rules didn't load" end
    return true
end
local function ipt_present() return run("iptables -C FORWARD -j MH_PROT_FWD") and run("iptables -C INPUT -j MH_PROT_IN") and run("ipset -n list mh_ti") end

local function nft_remove() run("nft delete table inet machome_prot") end
-- nftables: interval sets need non-overlapping ranges (no auto-merge here), so overlapping ranges are merged first
-- (into "a.b.c.d-e.f.g.h" ranges); country lists are merged per country, so each element still belongs to one country
local function n2ip(n) return string.format("%d.%d.%d.%d", math.floor(n / 16777216) % 256, math.floor(n / 65536) % 256, math.floor(n / 256) % 256, n % 256) end
local function merged(items)
    local r = {}
    for _, x in ipairs(items) do local s, e = cidr(x); if s then r[#r + 1] = { s, e } end end
    table.sort(r, function(a, b) return a[1] < b[1] end)
    local out, cs, ce = {}, nil, nil
    for _, x in ipairs(r) do
        if cs and x[1] <= ce + 1 then if x[2] > ce then ce = x[2] end
        else if cs then out[#out + 1] = n2ip(cs) .. "-" .. n2ip(ce) end; cs, ce = x[1], x[2] end
    end
    if cs then out[#out + 1] = n2ip(cs) .. "-" .. n2ip(ce) end
    return out
end
local function nft_apply(c)
    local ti, _, allow = want_sets(c)
    local geo = {}
    if c.geo.on then for _, cc in ipairs(c.geo.cc) do for _, x in ipairs(merged(lines(LD .. "/geo-" .. cc .. ".txt"))) do geo[#geo + 1] = x end end end
    local function set(name, items, counter)
        local s = "  set " .. name .. " { type ipv4_addr; flags interval;"
        if #items > 0 then s = s .. " elements = { " .. table.concat(items, ", ") .. " }" end
        return s .. " }"
    end
    local f, i = {}, {}
    f[#f + 1] = "ip daddr @allow4 return"; f[#f + 1] = "ip saddr @allow4 return"; i[#i + 1] = "ip saddr @allow4 return"
    if c.ti.on then
        f[#f + 1] = "ip daddr @ti4 jump mh_ti_out"
        f[#f + 1] = 'ip saddr @ti4 add @tihits_in { ip saddr counter } counter drop comment "mh:ti_in"'
        i[#i + 1] = 'ip saddr @ti4 add @tihits_in { ip saddr counter } counter drop comment "mh:ti_in"'
    end
    if c.geo.on then
        f[#f + 1] = 'ct state new ip saddr @geo4 add @geohits_in { ip saddr counter } counter drop comment "mh:geo_in"'
        i[#i + 1] = 'ct state new ip saddr @geo4 add @geohits_in { ip saddr counter } counter drop comment "mh:geo_in"'
        if c.geo.dir == "both" then f[#f + 1] = "ip daddr @geo4 jump mh_geo_out" end
    end
    -- every new connection that got through (count only)
    f[#f + 1] = 'ct state new counter comment "mh:all_new"'; i[#i + 1] = 'ct state new counter comment "mh:all_new"'
    local txt = "table inet machome_prot\ndelete table inet machome_prot\ntable inet machome_prot {\n" ..
        set("ti4", merged(ti)) .. "\n" .. set("geo4", geo) .. "\n" .. set("allow4", merged(allow)) .. "\n" ..
        -- per-address hit lists (2.9.0 top 5): interval sets can't count per element on these kernels, so each
        -- blocked address is added to a dynamic set with its own counter (forgotten after 2 h without a new block)
        '  set tihits_in { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2h; counter; }\n' ..
        '  set tihits_out { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2h; counter; }\n' ..
        '  set geohits_in { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2h; counter; }\n' ..
        '  set geohits_out { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2h; counter; }\n' ..
        '  chain mh_ti_out {\n    add @tihits_out { ip daddr counter }\n    limit rate 20/minute burst 10 packets log prefix "MHPROT TI OUT: " level warn\n    counter drop comment "mh:ti_out"\n  }\n' ..
        "  chain mh_geo_out {\n    add @geohits_out { ip daddr counter }\n" .. '    limit rate 20/minute burst 10 packets log prefix "MHPROT GEO OUT: " level warn\n' .. '    counter drop comment "mh:geo_out"\n  }\n' ..
        "  chain mh_fwd { type filter hook forward priority filter - 5; policy accept;\n    " .. table.concat(f, "\n    ") .. "\n  }\n" ..
        "  chain mh_in { type filter hook input priority filter - 5; policy accept;\n    " .. table.concat(i, "\n    ") .. "\n  }\n}\n"
    writef(LD .. "/nft.rules", txt)
    local out = sh("nft -f " .. LD .. "/nft.rules 2>&1; echo rc=$?")
    os.remove(LD .. "/nft.rules")
    if not out:match("rc=0") then return false, "nftables refused the rules: " .. trim(out):sub(1, 120) end
    return true
end
-- packets per blocked address since it was last added (forgotten after 2 h without a block), per list and direction:
-- name = "ti_in" | "ti_out" | "geo_in" | "geo_out"; key = the outside address, value = packets
local HITSET = { ipt = { ti_in = "mh_hti_in", ti_out = "mh_hti_out", geo_in = "mh_hgeo_in", geo_out = "mh_hgeo_out" },
                 nft = { ti_in = "tihits_in", ti_out = "tihits_out", geo_in = "geohits_in", geo_out = "geohits_out" } }
P.TOPKINDS = { "ti_in", "ti_out", "geo_in", "geo_out" }
function P.entry_hits(name)
    local b, out = P.backend(), {}
    if b == "ipt" then
        for k, p in sh("ipset list " .. HITSET.ipt[name] .. " 2>/dev/null | grep ' packets ' | grep -v ' packets 0 '"):gmatch("([%d%./%-]+) [^\n]-packets (%d+)") do if tonumber(p) > 1 then out[k] = tonumber(p) - 1 end end
    elseif b == "nft" then
        local set = HITSET.nft[name]   -- per-address hit lists (interval sets can't count per element on these kernels)
        for k, p in sh("nft list set inet machome_prot " .. set .. " | grep -oE '[0-9.]+(/[0-9]+|-[0-9.]+)? counter packets [1-9][0-9]*'"):gmatch("([%d%./%-]+) counter packets (%d+)") do out[k] = tonumber(p) end
    end
    return out
end
local function nft_present() return run("nft list table inet machome_prot") end

function P.remove() ipt_remove(); nft_remove() end
function P.present() local b = P.backend(); if b == "nft" then return nft_present() elseif b == "ipt" then return ipt_present() end; return false end
local function lists_ready(c)
    if c.ti.on and not readf(LD .. "/ti.txt") then return false end
    if c.geo.on then for _, cc in ipairs(c.geo.cc) do if not readf(LD .. "/geo-" .. cc .. ".txt") then return false end end end
    return true
end
-- (re)load the rules from the lists already downloaded
function P.load(c)
    c = c or P.cfg()
    if P.is_ap() or not (c.ti.on or c.geo.on) then P.remove(); return true end
    if not lists_ready(c) then return false, "lists not downloaded yet" end
    local b = P.backend()
    if not b then return false, "this router's firewall isn't supported" end
    local ok, err
    if b == "nft" then ok, err = nft_apply(c) else ok, err = ipt_apply(c) end
    local s = st_load(); s.applied = ok and os.time() or s.applied; s.err = (not ok) and err or nil; s.backend = b; st_save(s)
    return ok, err
end
-- download whatever is missing or older than a day (lists) / a week (countries), then load
function P.update(force)
    local c = P.cfg(); local s = st_load(); local now = os.time(); local errs = {}
    if c.ti.on and (force or not readf(LD .. "/ti.txt") or now - ((s.ti or {}).t or 0) > 86400) then
        local n, err = P.fetch_ti(); if not n then errs[#errs + 1] = err end
    end
    if c.geo.on then
        s = st_load(); s.geo = s.geo or {}
        for _, cc in ipairs(c.geo.cc) do
            if force or not readf(LD .. "/geo-" .. cc .. ".txt") or now - (s.geo[cc] or 0) > 7 * 86400 then
                if P.fetch_geo(cc) then s = st_load(); s.geo = s.geo or {}; s.geo[cc] = now; st_save(s) else errs[#errs + 1] = "the list for " .. cc:upper() .. " couldn't be downloaded" end
            end
        end
    end
    local ok, err = P.load(c)
    if not ok and err then errs[#errs + 1] = err end
    -- the country lookup names the countries in the Security card's top 5 (built once a week, kept in RAM)
    s = st_load()
    if (c.ti.on or c.geo.on) and (not readf(LD .. "/geodb.txt") or now - ((s.geodb or {}).t or 0) > 7 * 86400) then pcall(P.build_geodb) end
    s = st_load(); s.uerr = #errs > 0 and table.concat(errs, "; ") or nil; s.ut = now; st_save(s)
    return #errs == 0, s.uerr
end

-- background job (never blocks the page or the sampler)
function P.running() local pid = tonumber(trim(readf(PID) or "")); return pid ~= nil and (readf("/proc/" .. pid .. "/cmdline") or ""):find("protect", 1, true) ~= nil end
function P.start(mode)
    if P.running() then return false end
    os.execute("start-stop-daemon -S -b -m -p " .. PID .. " -x /usr/bin/lua -- /usr/lib/machome/protect.lua " .. (mode == "geodb" and "geodb" or "apply") .. " >/dev/null 2>&1")
    return true
end

-- ---------------------------------------------------------------- counters + blocked-connection log
function P.counters()
    local b, t = P.backend(), { ti_out = 0, ti_in = 0, geo_in = 0, geo_out = 0, all_new = 0 }
    if b == "ipt" then
        for _, ch in ipairs({ "MH_PROT_FWD", "MH_PROT_IN", "MH_TI_OUT", "MH_GEO_OUT", "MH_TI_IN", "MH_GEO_IN" }) do
            for line in sh("iptables -L " .. ch .. " -v -x -n 2>/dev/null"):gmatch("[^\n]+") do
                local pk, tag = line:match("^%s*(%d+)%s+%d+.-mh:(%w+_%w+)")
                if pk and t[tag] then t[tag] = t[tag] + tonumber(pk) end
            end
        end
    elseif b == "nft" then
        for line in sh("nft list table inet machome_prot"):gmatch("[^\n]+") do
            local pk, tag = line:match("counter packets (%d+) bytes %d+ [^\n]-comment \"mh:(%w+_%w+)\"")
            if pk and t[tag] then t[tag] = t[tag] + tonumber(pk) end
        end
    end
    return t
end
-- new "MHPROT ... OUT" kernel log lines since the last call: { kind, src, dst, mac, dpt, proto }
function P.new_hits(s)
    local last, newest, out = tonumber(s.klog) or -1, tonumber(s.klog) or -1, {}
    for line in sh("logread | grep 'MHPROT '"):gmatch("[^\n]+") do
        local ts = tonumber(line:match("kernel: %[%s*([%d%.]+)%]") or "")
        if ts and ts > last then
            local kind = line:match("MHPROT (%u+) OUT")
            -- MAC= is destination (6 bytes) : source (6 bytes) : type; the device here is the source
            local srcmac = line:match("MAC=%x%x:%x%x:%x%x:%x%x:%x%x:%x%x:(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)")
            out[#out + 1] = { ts = ts, kind = kind, src = line:match("SRC=([%d%.]+)"), dst = line:match("DST=([%d%.]+)"),
                mac = (srcmac or ""):upper(), dpt = line:match("DPT=(%d+)"), proto = line:match("PROTO=(%u+)") }
            if ts > newest then newest = ts end
        end
    end
    s.klog = newest
    return out
end

-- ---------------------------------------------------------------- 2: hold new devices
local function guest_net()
    local ip = trim(sh("uci -q get network.guest.ipaddr")); return ip:match("^(%d+%.%d+%.%d+)%.")
end
function P.should_hold(ip)
    local c = P.cfg()
    if not c.quar.on or P.is_ap() then return false end
    local g = guest_net()
    if c.quar.guest_ok and g and tostring(ip or ""):match("^" .. g:gsub("%.", "%%.") .. "%.") then return false end
    return true
end
-- block a brand-new device until approved (pause = GL's own client block list, the same as the Pause button)
function P.hold(mac, ip, name, pause)
    mac = tostring(mac or ""):upper(); if not mac:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then return false end
    local ok = pause(mac, true, ip)
    if ok then
        local raw = jread(CFG, {}); raw.quar = type(raw.quar) == "table" and raw.quar or {}; raw.quar.held = type(raw.quar.held) == "table" and raw.quar.held or {}
        raw.quar.held[mac] = { t = os.time(), ip = ip, name = name }
        P.save_cfg(raw); log("held new device " .. mac .. " until approved")
    end
    return ok
end
-- allow = true: unblock + mark known; false: stays blocked (manage it later in the Clients card)
function P.decide(mac, allow, pause)
    mac = tostring(mac or ""):upper(); if not mac:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then return { ok = false, err = "bad device" } end
    local raw = jread(CFG, {}); local held = type(raw.quar) == "table" and type(raw.quar.held) == "table" and raw.quar.held or {}
    local h = held[mac] or {}
    if allow then
        local ok = pause(mac, false, h.ip); if not ok then return { ok = false, err = "the router didn't accept the change" } end
        local f = io.open(DIR .. "/ack_devices", "a"); if f then f:write(mac .. "\n"); f:close() end
    end
    held[mac] = nil
    if type(raw.quar) == "table" then raw.quar.held = held; P.save_cfg(raw) end
    log((allow and "approved " or "kept blocked ") .. mac)
    return { ok = true }
end

-- ---------------------------------------------------------------- 3: live connections (nothing stored)
local DNSC = DIR .. "/protect_dns.json"
-- address -> name, from AdGuard's recent answers (NAS AdGuard set up in Router Home), cached 30 s
local function dns_names()
    local c = jread(DNSC, {}); if c.t and os.time() - c.t < 30 then return c.m or {} end
    local m = {}
    local okm, M = pcall(dofile, "/usr/lib/machome/more.lua")
    if okm and type(M) == "table" and M.adg_recent then
        local okr, list = pcall(M.adg_recent, 500)
        for _, e in ipairs(okr and type(list) == "table" and list or {}) do
            for _, ip in ipairs(e.ips or {}) do if not m[ip] then m[ip] = e.name end end
        end
    end
    writef(DNSC, cjson.encode({ t = os.time(), m = m }))
    return m
end
function P.conns(only)
    if only and not tostring(only):match("^%d+%.%d+%.%d+%.%d+$") then only = nil end
    local agg, total = {}, 0
    for line in (readf("/proc/net/nf_conntrack") or ""):gmatch("[^\n]+") do
        local src, dst = line:match("src=([%d%.]+) dst=([%d%.]+)")
        if src and dst and (not only or src == only) and P.is_private(src) and not P.is_private(dst) then
            local proto = line:match("^%S+%s+%d+%s+(%a+)") or "?"
            local dport = line:match("dport=(%d+)") or ""
            local bytes = 0; for b in line:gmatch("bytes=(%d+)") do bytes = bytes + tonumber(b) end
            local k = src .. "|" .. dst .. "|" .. dport
            local a = agg[k]; if not a then a = { src = src, dst = dst, port = tonumber(dport) or cjson.null, proto = proto, bytes = 0, n = 0 }; agg[k] = a end
            a.bytes = a.bytes + bytes; a.n = a.n + 1; total = total + 1
        end
    end
    local list = {}; for _, a in pairs(agg) do list[#list + 1] = a end
    table.sort(list, function(a, b) return a.bytes > b.bytes end)
    while #list > 40 do table.remove(list) end
    local names = dns_names()
    for _, a in ipairs(list) do
        a.name = names[a.dst] or cjson.null
        a.cc = P.country(a.dst) or cjson.null
        local bad = P.bad(a.dst); a.bad = bad and (bad == "SPHS" and "Spamhaus DROP" or "FireHOL level 1") or cjson.null
    end
    local s = st_load()
    return { ok = true, list = list, flows = total, geodb = readf(LD .. "/geodb.txt") ~= nil and true or false, geodb_busy = P.running(), ap = P.is_ap() }
end

-- ---------------------------------------------------------------- blocked-connection history (Security card)
-- last 24 h: hourly buckets in RAM (state); 7/30 days: daily totals in /etc/machome/protect_hist.json (35 days,
-- written at most once an hour, so it survives a restart without wearing the flash)
local HIST = EDIR .. "/protect_hist.json"
local KEYS = { "ti_out", "ti_in", "geo_in", "geo_out", "all_new" }
local function add(t, d) for _, k in ipairs(KEYS) do t[k] = (tonumber(t[k]) or 0) + (tonumber(d[k]) or 0) end end
function P.record(now, s)
    local cur = P.counters()
    local last = type(s.last) == "table" and s.last or nil
    s.last = cur
    if not last then return end
    local d, any = {}, false
    for _, k in ipairs(KEYS) do local v, lv = tonumber(cur[k]) or 0, tonumber(last[k]) or 0; d[k] = v >= lv and (v - lv) or v; if d[k] > 0 then any = true end end
    -- hourly (RAM)
    s.hr = type(s.hr) == "table" and s.hr or {}
    local hk = os.date("%Y%m%d%H", now)
    s.hr[hk] = s.hr[hk] or {}; add(s.hr[hk], d)
    local keep = {}; for i = 0, 23 do keep[os.date("%Y%m%d%H", now - i * 3600)] = true end
    for k in pairs(s.hr) do if not keep[k] then s.hr[k] = nil end end
    -- daily (flash, at most once an hour)
    s.dpend = type(s.dpend) == "table" and s.dpend or {}
    local dk = os.date("%Y-%m-%d", now)
    s.dpend[dk] = s.dpend[dk] or {}; add(s.dpend[dk], d)
    -- top 5 (owner, 2.9.0): which countries / bad ranges blocked the most. Per-entry counters (P.entry_hits) are
    -- turned into new blocks since the last minute, then added up per country (country list) or per range (bad list).
    s.eh = type(s.eh) == "table" and s.eh or {}
    -- split by direction (owner): ti_out/geo_out = your devices tried to reach them, ti_in/geo_in = they tried to
    -- reach you. Days saved before the split have plain "ti"/"geo" (both directions mixed) and are left out.
    for _, kind in ipairs(P.TOPKINDS) do
        local cur = P.entry_hits(kind); local lastk = type(s.eh[kind]) == "table" and s.eh[kind] or {}
        local top = s.dpend[dk].top or {}; s.dpend[dk].top = top; top[kind] = top[kind] or {}
        for k, v in pairs(cur) do
            local lv = tonumber(lastk[k]) or 0; local dv = v >= lv and (v - lv) or v
            -- kept per address/range; the country is looked up when the top 5 is shown (P.stats), so blocks
            -- counted before the country lookup existed still get their country
            if dv > 0 then top[kind][k] = (top[kind][k] or 0) + dv end
        end
        s.eh[kind] = cur
    end
    if s.hsave ~= hk and (any or next(s.dpend)) then
        local H = jread(HIST, {})
        for day, v in pairs(s.dpend) do
            H[day] = H[day] or {}; add(H[day], v)
            if type(v.top) == "table" then
                H[day].top = type(H[day].top) == "table" and H[day].top or {}
                for kind, m in pairs(v.top) do
                    local t = type(H[day].top[kind]) == "table" and H[day].top[kind] or {}
                    for k, n in pairs(m) do t[k] = (t[k] or 0) + n end
                    -- keep the 40 biggest per day (the file stays small)
                    local arr = {}; for k, n in pairs(t) do arr[#arr + 1] = { k, n } end
                    table.sort(arr, function(a, b) return a[2] > b[2] end)
                    local kept = {}; for i = 1, math.min(40, #arr) do kept[arr[i][1]] = arr[i][2] end
                    H[day].top[kind] = kept
                end
            end
        end
        local cut = os.date("%Y-%m-%d", now - 35 * 86400)
        for day in pairs(H) do if day < cut then H[day] = nil end end
        writef(HIST, cjson.encode(H)); s.dpend = {}; s.hsave = hk
    end
end
function P.stats(now)
    now = now or os.time()
    local s, H = st_load(), jread(HIST, {})
    for day, v in pairs(type(s.dpend) == "table" and s.dpend or {}) do   -- counted but not saved yet (saved once an hour)
        H[day] = H[day] or {}; add(H[day], v)
        if type(v.top) == "table" then
            H[day].top = type(H[day].top) == "table" and H[day].top or {}
            for kind, mm in pairs(v.top) do
                H[day].top[kind] = type(H[day].top[kind]) == "table" and H[day].top[kind] or {}
                for k, n in pairs(mm) do H[day].top[kind][k] = (H[day].top[kind][k] or 0) + (tonumber(n) or 0) end
            end
        end
    end
    local h24, d7, d30 = {}, {}, {}
    for _, v in pairs(type(s.hr) == "table" and s.hr or {}) do add(h24, v) end
    for i = 0, 29 do local v = H[os.date("%Y-%m-%d", now - i * 86400)]; if v then if i < 7 then add(d7, v) end; add(d30, v) end end
    for _, t in ipairs({ h24, d7, d30 }) do for _, k in ipairs(KEYS) do t[k] = tonumber(t[k]) or 0 end end
    -- top 5 over the last 7 days
    local sum = {}; for _, k in ipairs(P.TOPKINDS) do sum[k] = {} end
    local function addtop(v) if type(v) == "table" and type(v.top) == "table" then for kind, m in pairs(v.top) do if sum[kind] then for k, n in pairs(m) do sum[kind][k] = (sum[kind][k] or 0) + (tonumber(n) or 0) end end end end end
    for i = 0, 6 do addtop(H[os.date("%Y-%m-%d", now - i * 86400)]) end
    -- countries: add up per country now (keys are addresses)
    for _, kind in ipairs({ "geo_in", "geo_out" }) do
        local per = {}
        for k, n in pairs(sum[kind]) do
            local cc = k:match("^%l%l$") or P.country((k:match("^([%d%.]+)"))) or "?"
            if cc ~= "?" then per[cc] = (per[cc] or 0) + n end
        end
        sum[kind] = per
    end
    local top = {}
    for kind, m in pairs(sum) do
        local arr = {}; for k, n in pairs(m) do arr[#arr + 1] = { k = k, n = n } end
        table.sort(arr, function(a, b) return a.n > b.n end)
        local out = {}
        for i = 1, math.min(5, #arr) do
            local e = { n = arr[i].n }
            if kind:sub(1, 3) == "geo" then e.cc = arr[i].k
            else
                local first = arr[i].k:match("^([%d%.]+)")
                e.range = arr[i].k; e.cc = P.country(first) or cjson.null
                local b = P.bad(first); e.list = b == "SPHS" and "Spamhaus" or b == "FHL1" and "FireHOL" or cjson.null
            end
            out[#out + 1] = e
        end
        top[kind] = out
    end
    -- 7-day trend (owner): blocked per day, incoming and outgoing
    local days = {}
    for i = 6, 0, -1 do
        local dk = os.date("%Y-%m-%d", now - i * 86400); local v = H[dk] or {}
        days[#days + 1] = { d = dk, inb = (tonumber(v.ti_in) or 0) + (tonumber(v.geo_in) or 0), outb = (tonumber(v.ti_out) or 0) + (tonumber(v.geo_out) or 0) }
    end
    return { h24 = h24, d7 = d7, d30 = d30, top = top, days = days }
end

-- ---------------------------------------------------------------- status for the page
function P.status()
    local c, s = P.cfg(), st_load()
    local held = {}; for mac, h in pairs(c.quar.held) do held[#held + 1] = { mac = mac, ip = h.ip or cjson.null, name = h.name or cjson.null, t = h.t or cjson.null } end
    table.sort(held, function(a, b) return (tonumber(a.t) or 0) > (tonumber(b.t) or 0) end)
    local cnt = (c.ti.on or c.geo.on) and P.counters() or {}
    local base = type(s.base) == "table" and s.base or {}
    local today = {}; for k, v in pairs(cnt) do today[k] = math.max(0, v - (tonumber(base[k]) or 0)) end
    local ev, out_new, ack = P.events()
    -- oldest country list (they refresh weekly; the page flags lists that stopped updating)
    local gt; for _, cc in ipairs(c.geo.cc) do local v = tonumber((type(s.geo) == "table" and s.geo or {})[cc]); if v and (not gt or v < gt) then gt = v end end
    return { ok = true, events = ev, out_new = out_new, cleared = ack > 0 and ack or cjson.null, ap = P.is_ap(), backend = P.backend() or cjson.null,
        ti = { on = c.ti.on, allow = c.ti.allow, n = (s.ti or {}).n or 0, addrs = (s.ti or {}).addrs or 0, t = (s.ti or {}).t or cjson.null },
        stats = P.stats(), guard = (function() local okg, g = pcall(P.guard_status); return okg and g or { on = false, err = tostring(g):sub(1, 120) } end)(),
        geo ={ on = c.geo.on, cc = c.geo.cc, dir = c.geo.dir, each = c.geo.each, t = gt or cjson.null },
        quar = { on = c.quar.on, guest_ok = c.quar.guest_ok, held = held },
        summary = c.summary,
        active = P.present(), busy = P.running(), err = s.err or s.uerr or cjson.null, updated = s.ut or cjson.null,
        today = today, alerts_today = s.nalert or 0 }
end

-- ---------------------------------------------------------------- settings change from the page
local CC_OK = {}; for cc in ("ad ae af ag ai al am ao ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bw by bz ca cd cf cg ch ci ck cl cm cn co cr cu cv cw cy cz de dj dk dm do dz ec ee eg er es et fi fj fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gt gu gw gy hk hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg si sk sl sm sn so sr ss st sv sx sy sz tc td tg th tj tk tl tm tn to tr tt tv tw tz ua ug us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw"):gmatch("%l%l") do CC_OK[cc] = true end
function P.set(a)
    if type(a) ~= "table" then return { ok = false, err = "bad request" } end
    local raw = jread(CFG, {})
    raw.ti = type(raw.ti) == "table" and raw.ti or {}; raw.geo = type(raw.geo) == "table" and raw.geo or {}; raw.quar = type(raw.quar) == "table" and raw.quar or {}
    if type(a.ti) == "table" then
        if a.ti.on ~= nil then raw.ti.on = a.ti.on == true end
        if type(a.ti.allow) == "table" then
            local al = {}
            for _, x in ipairs(a.ti.allow) do
                x = trim(tostring(x)); if x ~= "" then
                    if not cidr(x) then return { ok = false, err = "“" .. x:sub(1, 40) .. "” isn't an address like 1.2.3.4 or 1.2.3.0/24" } end
                    if #al < 200 then al[#al + 1] = x end
                end
            end
            raw.ti.allow = al
        end
    end
    if type(a.geo) == "table" then
        if a.geo.on ~= nil then raw.geo.on = a.geo.on == true end
        if type(a.geo.cc) == "table" then
            local cc = {}; for _, x in ipairs(a.geo.cc) do x = tostring(x):lower(); if CC_OK[x] and #cc < 60 then cc[#cc + 1] = x end end
            raw.geo.cc = cc
        end
        if a.geo.dir ~= nil then raw.geo.dir = a.geo.dir == "both" and "both" or "in" end
        if a.geo.each ~= nil then raw.geo.each = a.geo.each == true end
    end
    if type(a.quar) == "table" then
        if a.quar.on ~= nil then raw.quar.on = a.quar.on == true end
        if a.quar.guest_ok ~= nil then raw.quar.guest_ok = a.quar.guest_ok == true end
    end
    if a.summary ~= nil then raw.summary = a.summary == true end
    if type(a.watch) == "table" then
        raw.watch = type(raw.watch) == "table" and raw.watch or {}
        if a.watch.on ~= nil then raw.watch.on = a.watch.on == true end
        if a.watch.dnsfix ~= nil then raw.watch.dnsfix = a.watch.dnsfix == true end
    end
    P.save_cfg(raw)
    local c = P.cfg()
    if c.ti.on or c.geo.on then P.start("apply") else P.remove() end
    -- the DNS redirect is applied (or removed) right away, not on the next minute
    if not P.is_ap() then if c.watch.dnsfix then local okd, errd = P.dnsfix_apply(); if not okd then P.dnsfix_remove(); raw.watch = type(raw.watch) == "table" and raw.watch or {}; raw.watch.dnsfix = false; P.save_cfg(raw); return { ok = false, err = "Couldn't send DNS back to AdGuard: " .. tostring(errd) } end elseif P.dnsfix_present() then P.dnsfix_remove() end end
    log("settings changed: known-bad " .. (c.ti.on and "on" or "off") .. ", countries " .. (c.geo.on and table.concat(c.geo.cc, ",") .. " " .. c.geo.dir or "off") .. ", hold new devices " .. (c.quar.on and "on" or "off"))
    return P.status()
end

-- ---------------------------------------------------------------- what devices here tried to reach (owner, 2.9.0)
-- The Security card's "See what happened" window. Kept in /tmp state (last 40 device+address pairs, merged with a
-- count); "Clear" stores the time in its own file (no race with the minute tick that rewrites the state file).
local ACK = DIR .. "/protect_ack"
local function uptime() local f = io.open("/proc/uptime"); local u = f and tonumber((f:read("*l") or ""):match("^([%d%.]+)")); if f then f:close() end; return u end
function P.add_event(s, h, now, hooks)
    local up = uptime(); local t = (up and h.ts) and math.floor(now - (up - h.ts)) or now
    local key = (h.kind or "?") .. "|" .. (h.src or "?") .. "|" .. h.dst
    for _, e in ipairs(s.ev) do
        if e.k == key then e.n = (e.n or 1) + 1; if t > (e.last or 0) then e.last = t; e.dpt = h.dpt or e.dpt end; return end
    end
    local which = h.kind == "TI" and P.bad(h.dst) or nil
    s.ev[#s.ev + 1] = { k = key, kind = h.kind == "TI" and "ti" or "geo", mac = h.mac ~= "" and h.mac or nil, ip = h.src,
        name = hooks and hooks.name and hooks.name(h.mac, h.src) or nil, dst = h.dst, dpt = h.dpt, proto = h.proto,
        cc = P.country(h.dst), list = which == "SPHS" and "Spamhaus" or which and "FireHOL" or nil, n = 1, first = t, last = t }
    table.sort(s.ev, function(a, b) return (a.last or 0) > (b.last or 0) end)
    -- keep the newest 40 dangerous-address and 60 country attempts (country blocks are busier; they mustn't push the others out)
    local kept, nk = {}, { ti = 0, geo = 0 }
    for _, e in ipairs(s.ev) do local k = e.kind == "ti" and "ti" or "geo"; nk[k] = nk[k] + 1; if nk[k] <= (k == "ti" and 40 or 60) then kept[#kept + 1] = e end end
    s.ev = kept
end
-- "Allow" (owner): stop blocking one address (both lists and directions: the allow list is checked first)
function P.allow_add(ip)
    ip = trim(tostring(ip or ""))
    if not (ip:match("^%d+%.%d+%.%d+%.%d+$") and cidr(ip)) then return { ok = false, err = "That isn't an address like 1.2.3.4" } end
    if P.is_private(ip) then return { ok = false, err = "That's a local address; it's never blocked" } end
    local raw = jread(CFG, {}); raw.ti = type(raw.ti) == "table" and raw.ti or {}
    local al = type(raw.ti.allow) == "table" and raw.ti.allow or {}
    for _, x in ipairs(al) do if x == ip then return { ok = true, already = true } end end
    if #al >= 200 then return { ok = false, err = "The allow list is full (200 entries)" } end
    al[#al + 1] = ip; raw.ti.allow = al; P.save_cfg(raw)
    local c = P.cfg(); if c.ti.on or c.geo.on then P.start("apply") end
    log("allowed " .. ip .. " (added to the allow list)")
    return { ok = true }
end
function P.ack_time() local f = io.open(ACK); local v = f and tonumber(f:read("*l") or ""); if f then f:close() end; return v or 0 end
function P.clear_out()
    local f = io.open(ACK, "w"); if f then f:write(os.time() .. "\n"); f:close() end
    log("blocked-attempt warning cleared"); return { ok = true }
end
function P.events()
    local s, ack = st_load(), P.ack_time(); local list, new = {}, 0
    for _, e in ipairs(type(s.ev) == "table" and s.ev or {}) do
        local isnew = (e.last or 0) > ack
        if isnew and e.kind == "ti" then new = new + 1 end
        list[#list + 1] = { kind = e.kind, mac = e.mac or cjson.null, ip = e.ip or cjson.null, name = e.name or cjson.null, dst = e.dst,
            dpt = e.dpt or cjson.null, proto = e.proto or cjson.null, cc = e.cc or cjson.null, list = e.list or cjson.null,
            n = e.n or 1, first = e.first or cjson.null, last = e.last or cjson.null, new = isnew }
    end
    return list, new, ack
end

-- ---------------------------------------------------------------- router watch (owner, 2.9.0-beta.3)
-- Watches the router itself, read-only:
--   1 changes the settings-change alert (uci) can't see: SSH keys, scheduled jobs, startup script, services, user
--     accounts, the admin password (only a short fingerprint is kept), new open ports. A firmware or Router Home
--     update starts a new baseline silently (those change files on purpose).
--   2 failed sign-ins: GL's admin page (nginx error log "login failed, client: <ip>") and SSH (dropbear)
--   3 ports devices opened by themselves through UPnP (miniupnpd leases)
--   4 devices that skip AdGuard: their own DNS server (port 53), encrypted DNS (DoT/DoQ port 853) or DNS-over-HTTPS
--     to a well-known public resolver
-- The only change it can make is the opt-in "Send DNS back to AdGuard" (watch.dnsfix): port 53 from the LAN to any
-- other server is redirected to the DNS server handed out by DHCP (AdGuard), port 853 is refused.
local GUARD, GACK, GST, DNSACK = EDIR .. "/guard.json", EDIR .. "/guard_ack", DIR .. "/guard_state.json", DIR .. "/guard_dnsack.json"
local function md5s(cmd) return (trim(sh(cmd .. " | md5sum")):match("^(%x+)") or ""):sub(1, 12) end
local function lan_nets()
    local out = {}
    for _, n in ipairs({ "lan", "guest" }) do
        local ip = trim(sh("uci -q get network." .. n .. ".ipaddr")):match("^(%S+)") or ""
        local a, bits = ip:match("^([%d%.]+)/(%d+)$"); if a then ip = a; bits = tonumber(bits) end
        local base = ip2n(ip)
        if base then
            if not bits then
                local m = ip2n(trim(sh("uci -q get network." .. n .. ".netmask"))) or 4294967040
                bits = 0; local x = m; for i = 31, 0, -1 do if x >= 2 ^ i then bits = bits + 1; x = x - 2 ^ i else break end end
            end
            local size = 2 ^ (32 - bits); local net = base - base % size
            out[#out + 1] = { name = n, ip = ip, bits = bits, s = net, e = net + size - 1 }
        end
    end
    return out
end
local function in_nets(nets, ip) local n = ip2n(ip); if not n then return nil end; for _, x in ipairs(nets) do if n >= x.s and n <= x.e then return x end end; return nil end
-- the DNS servers devices are told to use (DHCP option 6, e.g. AdGuard on the NAS) + the router; target = the first
-- option-6 server, else the router itself
local function dns_servers(nets)
    local t, first = {}, nil
    for a in (" " .. trim(sh("uci -q get dhcp.lan.dhcp_option"))):gmatch(" 6,([%d%.,]+)") do for ip in a:gmatch("[%d%.]+") do t[ip] = true; first = first or ip end end
    for _, x in ipairs(nets) do t[x.ip] = true end
    return t, first or (nets[1] and nets[1].ip)
end
P.lan_nets, P.dns_servers = lan_nets, dns_servers

-- 1 fingerprints of what the uci change log can't see
local function listening()
    local t = {}
    for line in sh("netstat -tlnp"):gmatch("[^\n]+") do
        local addr, prog = line:match("^tcp6?%s+%d+%s+%d+%s+(%S+)%s+%S+%s+LISTEN%s*(%S*)")
        local host, port = (addr or ""):match("^(.*):(%d+)$"); port = tonumber(port)
        if port and port < 10000 and not host:match("^127%.") and host ~= "::1" then t[tostring(port)] = t[tostring(port)] or ((prog or ""):match("^%d+/([^%s/]+)") or "?") end
    end
    return t
end
local function fingerprints()
    local f = {}
    local keys = "/etc/dropbear/authorized_keys /root/.ssh/authorized_keys"
    f.keys = md5s("cat " .. keys .. " 2>/dev/null")
    f.nkeys = tonumber(trim(sh("cat " .. keys .. " 2>/dev/null | grep -cE '(ssh-|ecdsa-|sk-)'"))) or 0
    f.cron = md5s("cat /etc/crontabs/* 2>/dev/null")
    f.rc = md5s("cat /etc/rc.local 2>/dev/null")
    f.pw = md5s("grep '^root:' /etc/shadow 2>/dev/null | cut -d: -f2")
    local u = {}; for l in (readf("/etc/passwd") or ""):gmatch("[^\n]+") do local n = l:match("^([^:]+):"); if n then u[#u + 1] = n end end; table.sort(u); f.users = u
    local sv = {}; for n in sh("ls /etc/init.d"):gmatch("%S+") do sv[#sv + 1] = n end; table.sort(sv); f.svc = sv
    local ports = {}; for p, prog in pairs(listening()) do ports[#ports + 1] = p .. "/" .. prog end; table.sort(ports); f.ports = ports
    return f
end
local function guard_ver() return trim(readf("/etc/glversion") or "") .. "|" .. trim(sh("date -r /usr/lib/machome/protect.lua +%s")) end
local function setdiff(a, b) local B, out = {}, {}; for _, x in ipairs(type(b) == "table" and b or {}) do B[x] = true end; for _, x in ipairs(type(a) == "table" and a or {}) do if not B[x] then out[#out + 1] = x end end; return out end
local function portmap(list) local t = {}; for _, x in ipairs(type(list) == "table" and list or {}) do local p, n = tostring(x):match("^(%d+)/(.*)$"); if p then t[p] = n end end; return t end
-- pend (2.9.4) = new ports already seen at the previous check: a new port only counts once it's still open 5 minutes
-- later, so programs that open a port for a moment at boot (GL's file sharing gl_nas_sys on 6000-6002, with no USB
-- drive) don't alert. Returns the changes + the set of new ports seen now.
local function guard_changes(old, cur, pend)
    local ch = {}
    local function add(id, title, detail, sev) ch[#ch + 1] = { id = id, title = title, detail = detail, sev = sev or "orange" } end
    if old.keys ~= cur.keys then add("keys", "SSH keys changed", "The keys that can sign in to the router over SSH changed (now " .. cur.nkeys .. " key" .. (cur.nkeys == 1 and "" or "s") .. ", before " .. tostring(old.nkeys or "?") .. ").", "red") end
    if old.pw ~= cur.pw then add("pw", "Admin password changed", "The router's admin (root) password was changed.", "red") end
    local nu = setdiff(cur.users, old.users); if #nu > 0 then add("users", "New user account", "New account" .. (#nu > 1 and "s" or "") .. " on the router: " .. table.concat(nu, ", ") .. ".", "red") end
    if old.cron ~= cur.cron then add("cron", "Scheduled jobs changed", "The router's scheduled jobs (crontab) changed.") end
    if old.rc ~= cur.rc then add("rc", "Startup script changed", "The router's startup script (/etc/rc.local) changed.") end
    local ns = setdiff(cur.svc, old.svc); if #ns > 0 then add("svc", "New service installed", "New service" .. (#ns > 1 and "s" or "") .. " on the router: " .. table.concat(ns, ", ") .. ".") end
    local op, np, seen = portmap(old.ports), {}, {}
    for p, n in pairs(portmap(cur.ports)) do
        if not op[p] then seen[p] = true; if not pend or pend[p] then np[#np + 1] = p .. (n ~= "?" and (" (" .. n .. ")") or "") end end
    end
    if #np > 0 then table.sort(np); add("ports", "New open port", "The router started listening on port" .. (#np > 1 and "s " or " ") .. table.concat(np, ", ") .. " (still open 5 minutes later).") end
    return ch, seen
end

-- 2 failed sign-ins since the last check: { t, ip, w = "web" | "ssh" }
local MON = { Jan = 1, Feb = 2, Mar = 3, Apr = 4, May = 5, Jun = 6, Jul = 7, Aug = 8, Sep = 9, Oct = 10, Nov = 11, Dec = 12 }
local function new_fails(g)
    local out = {}
    local wl = tonumber(g.wlast) or 0; local wn = wl
    for line in sh("grep -h 'login failed' /var/log/nginx/error.log | tail -300"):gmatch("[^\n]+") do
        local y, mo, d, H, M, S = line:match("^(%d+)/(%d+)/(%d+) (%d+):(%d+):(%d+)")
        local ip = line:match("client: ([%d%.]+)")
        if y and ip then
            local t = os.time({ year = tonumber(y), month = tonumber(mo), day = tonumber(d), hour = tonumber(H), min = tonumber(M), sec = tonumber(S) })
            if t > wl then out[#out + 1] = { t = t, ip = ip, w = "web" }; if t > wn then wn = t end end
        end
    end
    g.wlast = wn
    local sl = tonumber(g.slast) or 0; local sn = sl
    for line in sh("logread -e dropbear | grep -E 'Bad password|nonexistent user|Bad PAM' | tail -300"):gmatch("[^\n]+") do
        local mo, d, H, M, S, y = line:match("^%a+ (%a+)%s+(%d+) (%d+):(%d+):(%d+) (%d+)")
        local ip = line:match("from ([%d%.]+):%d+") or line:match("<([%d%.]+):%d+>")
        if mo and MON[mo] and ip then
            local t = os.time({ year = tonumber(y), month = MON[mo], day = tonumber(d), hour = tonumber(H), min = tonumber(M), sec = tonumber(S) })
            if t > sl then out[#out + 1] = { t = t, ip = ip, w = "ssh" }; if t > sn then sn = t end end
        end
    end
    g.slast = sn
    return out
end

-- 3 UPnP port openings
local function upnp_read()
    if not readf("/etc/init.d/miniupnpd") then return { installed = false, running = false, list = {} } end
    local lf = trim(sh("uci -q get upnpd.config.upnp_lease_file")); if lf == "" then lf = "/var/run/miniupnpd.leases" end
    local list = {}
    for l in (readf(lf) or ""):gmatch("[^\n]+") do
        local pr, ep, ip, ip2, rest = l:match("^(%u+):(%d+):([%d%.]+):(%d+):(.*)$")
        if pr and #list < 50 then list[#list + 1] = { proto = pr, port = tonumber(ep), ip = ip, iport = tonumber(ip2), desc = ((rest:match("^%d+:(.*)$") or rest)):sub(1, 60) } end
    end
    return { installed = true, running = trim(sh("pidof miniupnpd")) ~= "", list = list }
end

-- 4 devices skipping AdGuard (from the live connection table; nothing is logged)
local DOH = {}; for ip in ("8.8.8.8 8.8.4.4 1.1.1.1 1.0.0.1 1.1.1.2 1.0.0.2 1.1.1.3 1.0.0.3 9.9.9.9 149.112.112.112 9.9.9.11 149.112.112.11 94.140.14.14 94.140.15.15 94.140.14.15 94.140.15.16 208.67.222.222 208.67.220.220 185.228.168.9 185.228.169.9 76.76.2.0 76.76.10.0 194.242.2.2 194.242.2.3 194.242.2.4 45.90.28.0 45.90.30.0 86.54.11.1 86.54.11.100"):gmatch("%S+") do DOH[ip] = true end
local function dns_scan(nets, servers, target)
    local found, router = {}, nets[1] and nets[1].ip
    for line in (readf("/proc/net/nf_conntrack") or ""):gmatch("[^\n]+") do
        local dp = line:match("dport=(%d+)")
        if dp == "53" or dp == "853" or dp == "443" then
            local src, dst = line:match("src=([%d%.]+) dst=([%d%.]+)")
            local rsrc = line:match("src=[%d%.]+ .-src=([%d%.]+)")
            local kind = dp == "53" and "dns" or dp == "853" and "dot" or (DOH[dst] and "doh") or nil
            -- answered by the server it asked, or caught by the router's own DNS (GL's redirect) when AdGuard is the
            -- DNS server: both skip AdGuard. Answered by AdGuard (our redirect) = fine.
            local skipped = rsrc == dst or (kind == "dns" and rsrc == router and target ~= router)
            if kind and src and dst and skipped and not servers[src] and in_nets(nets, src) and not P.is_private(dst) then
                local f = found[src] or { kinds = {}, dst = {} }; found[src] = f
                f.kinds[kind] = true; f.dst[dst] = true
            end
        end
    end
    return found
end

-- opt-in: send DNS back to AdGuard
local function lan_dev() local d = trim(sh("ubus call network.interface.lan status | jsonfilter -e '@.l3_device'")); return d:match("^[%w%.%-_]+$") and d or "br-lan" end
function P.dnsfix_present()
    if P.backend() == "nft" then return run("nft list table inet machome_dns") end
    return run("iptables -t nat -L MH_DNSFIX -n") and sh("iptables -t nat -S PREROUTING"):find("MH_DNSFIX", 1, true) ~= nil
end
function P.dnsfix_remove()
    while run("iptables -t nat -D PREROUTING -i " .. lan_dev() .. " -j MH_DNSFIX") do end
    while run("iptables -t nat -D POSTROUTING -o " .. lan_dev() .. " -j MH_DNSFIX_POST") do end
    while run("iptables -D FORWARD -i " .. lan_dev() .. " -j MH_DNSFIX_FWD") do end
    for _, ch in ipairs({ "MH_DNSFIX", "MH_DNSFIX_POST" }) do run("iptables -t nat -F " .. ch); run("iptables -t nat -X " .. ch) end
    run("iptables -F MH_DNSFIX_FWD"); run("iptables -X MH_DNSFIX_FWD")
    if P.backend() == "nft" then run("nft delete table inet machome_dns") end
end
function P.dnsfix_apply()
    local nets = lan_nets(); local lan = nets[1]
    if not lan or lan.name ~= "lan" then return false, "the router's LAN settings couldn't be read" end
    local _, tgt = dns_servers(nets)
    if not tgt or not ip2n(tgt) then return false, "no DNS server is set for your devices" end
    local dev, router, net = lan_dev(), lan.ip, n2ip(lan.s) .. "/" .. lan.bits
    local b = P.backend()
    if b == "nft" then
        local dsts = tgt == router and ("{ " .. tgt .. " }") or ("{ " .. tgt .. ", " .. router .. " }")
        local txt = "table inet machome_dns\ndelete table inet machome_dns\ntable inet machome_dns {\n" ..
            "  chain mh_pre { type nat hook prerouting priority dstnat - 5; policy accept;\n" ..
            '    iifname "' .. dev .. '" ip saddr != ' .. tgt .. " ip daddr != " .. dsts .. " udp dport 53 dnat ip to " .. tgt .. ":53\n" ..
            '    iifname "' .. dev .. '" ip saddr != ' .. tgt .. " ip daddr != " .. dsts .. " tcp dport 53 dnat ip to " .. tgt .. ":53\n  }\n" ..
            "  chain mh_post { type nat hook postrouting priority srcnat - 5; policy accept;\n" ..
            '    oifname "' .. dev .. '" ip saddr ' .. net .. " ip daddr " .. tgt .. " udp dport 53 ct status dnat masquerade\n" ..
            '    oifname "' .. dev .. '" ip saddr ' .. net .. " ip daddr " .. tgt .. " tcp dport 53 ct status dnat masquerade\n  }\n" ..
            "  chain mh_fwd { type filter hook forward priority filter - 6; policy accept;\n" ..
            '    iifname "' .. dev .. '" ip daddr != ' .. tgt .. " tcp dport 853 reject with tcp reset\n" ..
            '    iifname "' .. dev .. '" ip daddr != ' .. tgt .. " udp dport 853 reject\n  }\n}\n"
        os.execute("mkdir -p " .. LD); writef(LD .. "/dns.rules", txt)
        local out = sh("nft -f " .. LD .. "/dns.rules 2>&1; echo rc=$?"); os.remove(LD .. "/dns.rules")
        if not out:match("rc=0") then return false, "nftables refused the rules: " .. trim(out):sub(1, 120) end
    elseif b == "ipt" or sh("command -v iptables") ~= "" then
        local c = {}
        local function A(x) c[#c + 1] = "iptables " .. x end
        A("-t nat -N MH_DNSFIX"); A("-t nat -F MH_DNSFIX"); A("-t nat -N MH_DNSFIX_POST"); A("-t nat -F MH_DNSFIX_POST"); A("-N MH_DNSFIX_FWD"); A("-F MH_DNSFIX_FWD")
        A("-t nat -A MH_DNSFIX -s " .. tgt .. " -j RETURN"); A("-t nat -A MH_DNSFIX -d " .. tgt .. " -j RETURN"); A("-t nat -A MH_DNSFIX -d " .. router .. " -j RETURN")
        for _, pr in ipairs({ "udp", "tcp" }) do
            A("-t nat -A MH_DNSFIX -p " .. pr .. " --dport 53 -j DNAT --to-destination " .. tgt .. ":53")
            -- AdGuard is on the same network: its answer has to come back through the router, so the device sees the
            -- reply from the address it asked (AdGuard then lists these lookups under the router)
            A("-t nat -A MH_DNSFIX_POST -s " .. net .. " -d " .. tgt .. " -p " .. pr .. " --dport 53 -m conntrack --ctstate DNAT -j MASQUERADE")
        end
        A("-A MH_DNSFIX_FWD ! -d " .. tgt .. " -p tcp --dport 853 -j REJECT --reject-with tcp-reset"); A("-A MH_DNSFIX_FWD ! -d " .. tgt .. " -p udp --dport 853 -j REJECT")
        c[#c + 1] = "iptables -t nat -C PREROUTING -i " .. dev .. " -j MH_DNSFIX || iptables -t nat -I PREROUTING 1 -i " .. dev .. " -j MH_DNSFIX"
        c[#c + 1] = "iptables -t nat -C POSTROUTING -o " .. dev .. " -j MH_DNSFIX_POST || iptables -t nat -I POSTROUTING 1 -o " .. dev .. " -j MH_DNSFIX_POST"
        c[#c + 1] = "iptables -C FORWARD -i " .. dev .. " -j MH_DNSFIX_FWD || iptables -I FORWARD 1 -i " .. dev .. " -j MH_DNSFIX_FWD"
        for _, x in ipairs(c) do os.execute(x .. " >/dev/null 2>&1") end
        if not P.dnsfix_present() then return false, "the firewall rules didn't load" end
    else return false, "this router's firewall isn't supported" end
    log("DNS from devices is sent back to " .. tgt .. " (Send DNS back to AdGuard)")
    return true
end

-- every minute from the sampler (extras.lua), also on access points (1 and 2 only there)
local guard_t = 0
function P.guard_tick(now, hooks)
    if now - guard_t < 55 then return end; guard_t = now
    local c, ap = P.cfg(), P.is_ap()
    -- the DNS redirect heals after a firewall restart and goes when switched off
    if not ap and c.watch.dnsfix then if not P.dnsfix_present() then local ok, err = P.dnsfix_apply(); if not ok then log("DNS redirect couldn't load: " .. tostring(err)) end end
    elseif now % 600 < 60 and P.dnsfix_present() then P.dnsfix_remove() end
    if not c.watch.on then return end
    local g = jread(GST, {}); local first = g.init == nil; g.init = true
    local function nm(ip) return hooks and hooks.name and hooks.name(nil, ip) or nil end
    -- 1 changes to the router itself (every 5 minutes; the baseline lives in flash, written only when it changes)
    if now - (tonumber(g.fpt) or 0) >= 290 then
        g.fpt = now
        local cur, B, ver = fingerprints(), jread(GUARD, {}), guard_ver()
        if type(B.fp) ~= "table" or B.ver ~= ver then
            if type(B.fp) == "table" then log("router watch: new baseline after a firmware or Router Home update") end
            B.fp = cur; B.ver = ver; B.changes = type(B.changes) == "table" and B.changes or {}
            os.execute("mkdir -p " .. EDIR); writef(GUARD, cjson.encode(B))
        else
            local pend = type(g.pport) == "table" and g.pport or {}
            local ch, seen = guard_changes(B.fp, cur, pend)
            -- new ports not confirmed yet stay out of the saved baseline, so the next check still sees them as new
            local unconf = {}; for p in pairs(seen) do if not pend[p] then unconf[p] = true end end
            g.pport = seen
            if next(unconf) then
                local keep = {}; for _, x in ipairs(cur.ports) do if not unconf[tostring(x):match("^(%d+)/")] then keep[#keep + 1] = x end end
                cur.ports = keep
            end
            if #ch > 0 then
                B.changes = type(B.changes) == "table" and B.changes or {}
                for _, x in ipairs(ch) do
                    x.t = now; table.insert(B.changes, 1, x)
                    log("router watch: " .. x.title)
                    hooks.alert("security", "🚨 Router changed: " .. x.title, x.detail .. " (" .. os.date("%I:%M %p", now) .. ")\nIf you or an app you installed did this, press **That was me** in the Security card. If not, someone may have access to your router: change the admin password, check your SSH keys, and run the vulnerability check.", x.sev == "red" and "red" or "orange")
                end
                while #B.changes > 20 do table.remove(B.changes) end
                B.fp = cur; writef(GUARD, cjson.encode(B))
            end
        end
    end
    -- 2 failed sign-ins (kept 7 days in RAM). SSH failures already alert one by one (Sign-in alerts in extras.lua);
    -- the admin page alerts at 3+ wrong passwords from one address within 10 minutes, at most once an hour per address
    g.fails = type(g.fails) == "table" and g.fails or {}
    for _, f in ipairs(new_fails(g)) do g.fails[#g.fails + 1] = f end
    local kept = {}; for _, f in ipairs(g.fails) do if (tonumber(f.t) or 0) > now - 7 * 86400 then kept[#kept + 1] = f end end
    while #kept > 400 do table.remove(kept, 1) end
    g.fails = kept
    g.fal = type(g.fal) == "table" and g.fal or {}
    if not first then
        local recent = {}
        for _, f in ipairs(g.fails) do if f.w == "web" and f.t > now - 600 then recent[f.ip] = (recent[f.ip] or 0) + 1 end end
        for ip, n in pairs(recent) do
            if n >= 3 and now - (tonumber(g.fal[ip]) or 0) > 3600 then
                g.fal[ip] = now
                local lan = P.is_private(ip)
                local who = lan and ((nm(ip) or ip) .. "** (a device on your network)") or (ip .. "** (from the internet)")
                hooks.alert("login", "🔐 Wrong admin password " .. n .. " times", "**" .. n .. "** failed sign-ins to the router's admin page within 10 minutes from **" .. who .. ". If that wasn't you, someone is guessing the password: make sure it's long and not used anywhere else." ..
                    (lan and "" or " The admin page shouldn't be reachable from the internet: check remote access in GL's settings."), "orange")
            end
        end
    end
    if not ap then
        -- 3 UPnP: a new opening = one alert (the first look after a restart only takes note)
        local u = upnp_read()
        local cur = {}; for _, x in ipairs(u.list) do cur[x.proto .. ":" .. x.port .. ":" .. x.ip] = x end
        g.unew = type(g.unew) == "table" and g.unew or {}
        if type(g.upnp) == "table" then
            for k, x in pairs(cur) do if not g.upnp[k] then
                local dev = nm(x.ip) or x.ip
                g.unew[#g.unew + 1] = now
                hooks.alert("protect", "🔌 " .. dev .. " opened a port to the internet", "**" .. dev .. "** used UPnP to open port **" .. x.port .. " (" .. x.proto .. ")**" .. (x.desc ~= "" and (" for “" .. x.desc .. "”") or "") ..
                    ". Anyone on the internet can now reach that device on that port. Game consoles and video calls do this; cameras and devices you don't recognise shouldn't. To stop it, turn UPnP off in GL's settings.", "orange")
            end end
        end
        local seen = {}; for k in pairs(cur) do seen[k] = true end; g.upnp = seen
        local uk = {}; for _, t in ipairs(g.unew) do if t > now - 7 * 86400 then uk[#uk + 1] = t end end; g.unew = uk
        for _, x in ipairs(u.list) do x.name = nm(x.ip) end
        g.ulist, g.uinst, g.uon = u.list, u.installed, u.running
        -- 4 devices skipping AdGuard: seen in the last 24 h; one alert per device per week
        local nets = lan_nets(); local servers, tgt = dns_servers(nets)
        g.dns = type(g.dns) == "table" and g.dns or {}; g.dal = type(g.dal) == "table" and g.dal or {}
        local found = dns_scan(nets, servers, tgt)
        -- other GL.iNet routers / access points here (e.g. a Flint in AP mode) run their own checks against public DNS
        -- servers on purpose (Router Home's VPN + DNS checks: dig @1.1.1.1 ...); they aren't devices skipping AdGuard
        for ip in pairs(found) do local who = nm(ip); if who and tostring(who):match("^GL%-") then found[ip] = nil; g.dns[ip] = nil end end
        local dack = jread(DNSACK, {})
        for ip, f in pairs(found) do
            local e = type(g.dns[ip]) == "table" and g.dns[ip] or nil
            -- dismissed in the Security card: seen again afterwards = a fresh entry (old servers/kinds dropped)
            if e and (tonumber(dack[ip]) or 0) >= (tonumber(e.last) or 0) then e = nil end
            e = e or { first = now, kinds = {}, dst = {} }
            e.last = now; e.name = nm(ip) or e.name
            for k in pairs(f.kinds) do e.kinds[k] = true end
            local nd = 0; for _ in pairs(e.dst) do nd = nd + 1 end
            for d in pairs(f.dst) do if not e.dst[d] and nd < 5 then e.dst[d] = true; nd = nd + 1 end end
            g.dns[ip] = e
            if not first and now - (tonumber(g.dal[ip]) or 0) > 7 * 86400 then
                g.dal[ip] = now
                local how = {}; if e.kinds.dns then how[#how + 1] = "its own DNS server" end; if e.kinds.dot then how[#how + 1] = "encrypted DNS (DNS over TLS)" end; if e.kinds.doh then how[#how + 1] = "DNS over HTTPS" end
                local dl = {}; for d in pairs(e.dst) do dl[#dl + 1] = d end
                local dev = e.name or ip
                hooks.alert("protect", "📡 " .. dev .. " is skipping AdGuard", "**" .. dev .. "** is using " .. table.concat(how, " and ") .. " (" .. table.concat(dl, ", ") .. ") instead of AdGuard, so ad and tracker blocking doesn't apply to it." ..
                    (c.watch.dnsfix and "" or " Turn on “Send DNS back to AdGuard” in Settings → Protection") .. (e.kinds.doh and ", or turn off “Secure DNS” / “Private DNS” on the device." or "."), "orange")
            end
        end
        for ip, e in pairs(g.dns) do if type(e) ~= "table" or now - (tonumber(e.last) or 0) > 86400 then g.dns[ip] = nil end end
        for ip, t in pairs(g.dal) do if now - (tonumber(t) or 0) > 7 * 86400 then g.dal[ip] = nil end end
    end
    writef(GST, cjson.encode(g))
end
function P.guard_ack() os.execute("mkdir -p " .. EDIR); writef(GACK, os.time() .. "\n"); log("router changes acknowledged (That was me)"); return { ok = true } end
-- "Dismiss" on a device skipping AdGuard (owner): hidden until it's seen doing it again. Own file (RAM), so no race
-- with the minute tick that rewrites the state file.
function P.guard_dns_dismiss(ip)
    ip = trim(tostring(ip or ""))
    if not ip2n(ip) then return { ok = false, err = "bad address" } end
    local d = jread(DNSACK, {}); local now = os.time()
    for k, t in pairs(d) do if now - (tonumber(t) or 0) > 86400 then d[k] = nil end end
    d[ip] = now; os.execute("mkdir -p " .. DIR); writef(DNSACK, cjson.encode(d))
    log("device skipping AdGuard dismissed: " .. ip); return { ok = true }
end
local function arr(t) return type(t) == "table" and t or {} end
function P.guard_status()
    local c, B, g, now = P.cfg(), jread(GUARD, {}), jread(GST, {}), os.time()
    local ack = tonumber(trim(readf(GACK) or "")) or 0
    local changes, unseen = {}, 0
    for _, x in ipairs(arr(B.changes)) do if (tonumber(x.t) or 0) > now - 30 * 86400 then
        local new = (tonumber(x.t) or 0) > ack; if new then unseen = unseen + 1 end
        changes[#changes + 1] = { t = x.t, title = x.title, detail = x.detail, sev = x.sev or "orange", new = new } end end
    local f24, f7, by = 0, 0, {}
    for _, f in ipairs(arr(g.fails)) do local t = tonumber(f.t) or 0
        if t > now - 7 * 86400 then f7 = f7 + 1 end
        if t > now - 86400 then f24 = f24 + 1; local k = tostring(f.w) .. "|" .. tostring(f.ip); by[k] = (by[k] or 0) + 1 end end
    local fl = {}; for k, n in pairs(by) do local w, ip = k:match("^(%a+)|(.*)$"); fl[#fl + 1] = { w = w, ip = ip, n = n, lan = P.is_private(ip) } end
    table.sort(fl, function(a, b) return a.n > b.n end); while #fl > 5 do table.remove(fl) end
    local dns, dack = {}, jread(DNSACK, {})
    for ip, e in pairs(arr(g.dns)) do if type(e) == "table" and (tonumber(dack[ip]) or 0) < (tonumber(e.last) or 0) then
        local k, d = {}, {}; for x in pairs(arr(e.kinds)) do k[#k + 1] = x end; for x in pairs(arr(e.dst)) do d[#d + 1] = x end; table.sort(d)
        dns[#dns + 1] = { ip = ip, name = e.name or cjson.null, kinds = k, dst = d, last = e.last or cjson.null } end end
    table.sort(dns, function(a, b) return (tonumber(a.last) or 0) > (tonumber(b.last) or 0) end)
    local _, tgt = dns_servers(lan_nets())
    local ap = P.is_ap()
    return { ok = true, on = c.watch.on, ap = ap, ready = g.init == true and type(B.fp) == "table", changes = changes, unseen = unseen,
        fails24 = f24, fails7 = f7, fails = fl, dns = dns, dnsfix = c.watch.dnsfix, dnsfix_active = (not ap and c.watch.dnsfix) and P.dnsfix_present() or false, dns_target = tgt or cjson.null,
        upnp = { installed = g.uinst == true, on = g.uon == true, list = arr(g.ulist), new7 = #arr(g.unew) } }
end
-- the weekly report's Security section (extras.lua weekly_tick): plain lines, empty when there's nothing to say
function P.guard_week(now)
    now = now or os.time()
    local c, out = P.cfg(), {}
    if (c.ti.on or c.geo.on) and not P.is_ap() then
        local okst, st = pcall(P.stats, now)
        if okst and type(st) == "table" then
            local d = st.d7 or {}
            local inn, o = (d.ti_in or 0) + (d.geo_in or 0), (d.ti_out or 0) + (d.geo_out or 0)
            out[#out + 1] = string.format("Blocked **%d** connection%s from the internet and **%d** from devices here.", inn, inn == 1 and "" or "s", o)
            local gt = ((st.top or {}).geo_in or {})[1]; if type(gt) == "table" and type(gt.cc) == "string" then out[#out + 1] = "Most blocked country: **" .. gt.cc:upper() .. "** (" .. gt.n .. ")." end
        end
    end
    if not c.watch.on then return out end
    local s = P.guard_status()
    local wk = {}; for _, x in ipairs(s.changes) do if (tonumber(x.t) or 0) > now - 7 * 86400 then wk[#wk + 1] = x.title end end
    out[#out + 1] = #wk > 0 and ("⚠ Router changes: **" .. table.concat(wk, ", ") .. "**. Check them in the Security card.") or "No changes to SSH keys, passwords, startup scripts or services."
    out[#out + 1] = s.fails7 > 0 and ("Failed sign-ins to the router: **" .. s.fails7 .. "**.") or "No failed sign-ins to the router."
    if not s.ap then
        if s.upnp.installed and s.upnp.on then out[#out + 1] = "UPnP: **" .. #s.upnp.list .. "** port" .. (#s.upnp.list == 1 and "" or "s") .. " open" .. (s.upnp.new7 > 0 and (", " .. s.upnp.new7 .. " opened this week") or "") .. "." end
        if #s.dns > 0 then local n = {}; for _, d in ipairs(s.dns) do n[#n + 1] = d.name ~= cjson.null and d.name or d.ip end
            out[#out + 1] = "Skipping AdGuard: **" .. table.concat(n, ", ") .. "**" .. (s.dnsfix_active and " (being sent back to AdGuard)." or ".") end
    end
    return out
end

-- "Both ways" check (owner's pick): before blocking countries for outgoing connections too, what would stop working
-- right now (live connections from devices here into those countries) and where the router's VPN servers are
function P.bothcheck(cc)
    local want, nw = {}, 0; for _, x in ipairs(type(cc) == "table" and cc or {}) do x = tostring(x):lower(); if CC_OK[x] then want[x] = true; nw = nw + 1 end end
    if not readf(LD .. "/geodb.txt") then return { ok = true, nodb = true, conns = {}, vpn = {} } end
    local nets, leases, cache, agg = lan_nets(), {}, {}, {}
    for l in (readf("/tmp/dhcp.leases") or ""):gmatch("[^\n]+") do local ip, h = l:match("^%S+ %S+ (%S+) (%S+)"); if ip and h ~= "*" then leases[ip] = h end end
    local servers = dns_servers(nets)
    local function ccof(ip) if cache[ip] == nil then cache[ip] = P.country(ip) or false end; return cache[ip] or nil end
    if nw > 0 then for line in (readf("/proc/net/nf_conntrack") or ""):gmatch("[^\n]+") do
        local src, dst = line:match("src=([%d%.]+) dst=([%d%.]+)")
        if src and in_nets(nets, src) and not P.is_private(dst) then
            local x = ccof(dst)
            if x and want[x] then
                local k = src .. "|" .. x
                local a = agg[k]; if not a then a = { ip = src, name = leases[src] or cjson.null, dns = servers[src] == true, cc = x, n = 0, dsts = {}, seen = {} }; agg[k] = a end
                a.n = a.n + 1
                local d = dst .. ":" .. (line:match("dport=(%d+)") or "?")
                if not a.seen[d] and #a.dsts < 3 then a.seen[d] = true; a.dsts[#a.dsts + 1] = d end
            end
        end
    end end
    local list = {}; for _, a in pairs(agg) do a.seen = nil; list[#list + 1] = a end
    table.sort(list, function(a, b) return a.n > b.n end); while #list > 15 do table.remove(list) end
    local vpn = {}
    for line in sh("wg show all endpoints"):gmatch("[^\n]+") do
        local via, ip = line:match("^(%S+)%s+%S+%s+([%d%.]+):%d+")
        if via and ip then local x = ccof(ip); vpn[#vpn + 1] = { via = via, cc = x or cjson.null, hit = (x and want[x]) == true } end
    end
    return { ok = true, conns = list, vpn = vpn }
end
-- quick check after a change: AdGuard still answers names it has to look up on the internet, tunnels still connected
function P.health()
    local _, tgt = dns_servers(lan_nets())
    local name = "rh" .. os.time() .. math.random(100, 999) .. ".example.com"
    -- any answer counts (busybox: "*** Can't find x: No answer" / "NXDOMAIN" / "Name:"); a timeout doesn't
    local out = (tgt and sh("nslookup " .. name .. " " .. tgt .. " 2>&1") or ""):lower()
    local dns = not out:find("timed out", 1, true) and not out:find("no servers", 1, true) and
        (out:find("nxdomain", 1, true) ~= nil or out:find("can't find", 1, true) ~= nil or out:find("name:", 1, true) ~= nil)
    local tun, now = {}, os.time()
    for line in sh("wg show all latest-handshakes"):gmatch("[^\n]+") do
        local via, ts = line:match("^(%S+)%s+%S+%s+(%d+)"); ts = tonumber(ts)
        if via and ts and ts > 0 then tun[#tun + 1] = { via = via, ok = now - ts < 180 } end
    end
    return { ok = true, dns = dns, dns_target = tgt or cjson.null, tunnels = tun }
end

-- ---------------------------------------------------------------- every minute, from the sampler (extras.lua)
-- hooks: alert(kind, title, desc, color, fields), name(mac, ip) -> device name
local tick_t, upd_t = 0, 0
function P.tick(now, hooks)
    if now - tick_t < 55 then return end; tick_t = now
    local c = P.cfg()
    if not (c.ti.on or c.geo.on) then if now % 600 < 60 and P.present() then P.remove() end; return end
    if P.is_ap() then if P.present() then P.remove() end; return end
    -- self-heal: a firewall restart (GL's pages do that) flushes our rules; a reboot empties /tmp
    if not P.running() then
        if not lists_ready(c) then P.start("apply")
        elseif not P.present() then local ok, err = P.load(c); if ok then log("rules restored after a firewall restart") elseif err then log("couldn't restore rules: " .. err) end end
        if now - upd_t > 3600 then upd_t = now; local s = st_load(); if c.ti.on and now - ((s.ti or {}).t or 0) > 86400 then P.start("apply") end end
    end
    local s = st_load()
    pcall(P.record, now, s)   -- 24 h / 7 day / 30 day counts for the Security card
    -- day bookkeeping: today's counts start from a baseline, one alert per device+address per day
    local day = os.date("%Y-%m-%d", now)
    if s.day ~= day then
        if s.day and c.summary then
            local t = P.counters(); local b = type(s.base) == "table" and s.base or {}
            local inn = math.max(0, (t.ti_in or 0) - (b.ti_in or 0)) + math.max(0, (t.geo_in or 0) - (b.geo_in or 0))
            local out = math.max(0, (t.ti_out or 0) - (b.ti_out or 0)) + math.max(0, (t.geo_out or 0) - (b.geo_out or 0))
            -- top country / address this week (owner: more than just totals)
            local tops = ""
            local okst, st = pcall(P.stats, now)
            if okst and type(st) == "table" and type(st.top) == "table" then
                local g, a, o = (st.top.geo_in or {})[1], (st.top.ti_in or {})[1], (st.top.ti_out or {})[1]
                if type(g) == "table" and type(g.cc) == "string" then tops = tops .. "\nMost blocked country this week: **" .. g.cc:upper() .. "** (" .. g.n .. ")." end
                if type(a) == "table" and type(a.range) == "string" then tops = tops .. "\nMost blocked address: **" .. a.range .. "**" .. (type(a.cc) == "string" and (" (" .. a.cc:upper() .. ")") or "") .. ", " .. a.n .. " times." end
                if type(o) == "table" and type(o.range) == "string" then tops = tops .. "\nYour devices most often tried: **" .. o.range .. "**, " .. o.n .. " times. Details: Security card → Outbound." end
            end
            if inn + out > 0 then hooks.alert("protect", "🛡️ Protection summary for " .. s.day,
                string.format("Blocked **%d** connection attempt%s from the internet and **%d** from devices here (known-bad addresses%s).", inn, inn == 1 and "" or "s", out, c.geo.on and " and blocked countries" or "") .. tops, "blue") end
        end
        s.day = day; s.base = P.counters(); s.alerted = {}; s.nalert = 0
    end
    -- rules reloaded (counters start from 0 again): move the baseline down so "today" stays right
    do local t = P.counters(); local b = type(s.base) == "table" and s.base or {}; for k, v in pairs(t) do if (tonumber(b[k]) or 0) > v then b[k] = 0 end end; s.base = b end
    s.alerted = type(s.alerted) == "table" and s.alerted or {}
    -- first run with the event list (2.9.0): read the whole log once so earlier attempts show up too (no alerts for those)
    local seen = tonumber(s.klog) or -1
    if type(s.ev) ~= "table" then s.ev = {}; s.klog = -1 end
    for _, h in ipairs(P.new_hits(s)) do
        if h.dst then pcall(P.add_event, s, h, now, hooks) end
        local key = (h.src or "?") .. "|" .. (h.dst or "?")
        if h.dst and (h.kind == "TI" or c.geo.each) and (h.ts or 0) > seen and not s.alerted[key] and (s.nalert or 0) < 30 then
            s.alerted[key] = true; s.nalert = (s.nalert or 0) + 1
            local dev = hooks.name(h.mac, h.src) or h.src or "A device"
            if h.kind == "TI" then
                local which = P.bad(h.dst); which = which == "SPHS" and "Spamhaus DROP (hijacked or criminal networks)" or "FireHOL level 1 (known attackers and malware)"
                hooks.alert("protect", "🛡️ Blocked: " .. dev .. " tried to reach a known-bad address",
                    "**" .. dev .. "** tried to connect to **" .. h.dst .. "**" .. (h.dpt and (" (port " .. h.dpt .. ")") or "") .. ", which is on " .. which .. ". The router blocked it. A device that does this repeatedly may be infected: check it, or pause it from the Clients card. If you trust this address, add it to the allow list in Settings → Protection.", "red")
            else
                local cc = P.country(h.dst)
                hooks.alert("protect", "🌍 Blocked: " .. dev .. " tried to reach a blocked country",
                    "**" .. dev .. "** tried to connect to **" .. h.dst .. "**" .. (cc and (" (" .. cc:upper() .. ")") or "") .. ". Country blocking (both ways) stopped it.", "orange")
            end
        end
    end
    st_save(s)
end

-- ---------------------------------------------------------------- command line (background jobs, Undo)
if arg and arg[0] and arg[0]:match("protect%.lua$") then
    local mode = arg[1]
    if mode == "apply" then local ok, e = pcall(P.update, arg[2] == "force"); if not ok then log("update failed: " .. tostring(e):sub(1, 150)) end; os.remove(PID)
    elseif mode == "geodb" then local ok, e = pcall(P.build_geodb); if not ok then log("country lookup failed: " .. tostring(e):sub(1, 150)) end; os.remove(PID)
    elseif mode == "off" then
        P.remove(); P.dnsfix_remove()
        local raw = jread(CFG, {}); if type(raw.ti) == "table" then raw.ti.on = false end; if type(raw.geo) == "table" then raw.geo.on = false end
        if type(raw.watch) == "table" then raw.watch.dnsfix = false end
        P.save_cfg(raw); log("all protection rules removed (Undo)"); print("protection rules removed")
    end
end
return P
