-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright 2026 Cisco Systems, Inc. and its affiliates
--
-- Decoder of the DefenseClaw agent shield's dc_events map (policy.h,
-- struct dc_event_key and struct dc_event). One log record per snapshot:
-- every entry with its process, rule, operation and counts, and the drop
-- record's count as dropped (absent when the map holds none). The DefenseClaw
-- sensor helper reads these records from the Shirudo map export.

local KEY_SIZE = 8
local VALUE_SIZE = 120
local RULE_DROPPED = 65535 -- policy.h DC_RULE_DROPPED

local OPS = {
	[1] = "open_write", [2] = "open_read", [4] = "truncate", [8] = "rename",
	[16] = "unlink", [32] = "create", [64] = "link", [128] = "symlink",
}

local function byte_at(hex, off)
	return tonumber(string.sub(hex, off * 2 + 1, off * 2 + 2), 16) or 0
end

local function u16(hex, off)
	return byte_at(hex, off) + byte_at(hex, off + 1) * 256
end

local function u32(hex, off)
	return u16(hex, off) + u16(hex, off + 2) * 65536
end

local function cstring(hex, off, len)
	local out = {}
	for i = 0, len - 1 do
		local b = byte_at(hex, off + i)
		if b == 0 then
			break
		end
		out[#out + 1] = string.char(b)
	end
	return table.concat(out)
end

function decode(input)
	local records = {}
	local dropped = nil
	local data = input.data or {}
	for _, entry in ipairs(data.entries or {}) do
		local key, value = entry.key_hex or "", entry.value_hex or ""
		if #key >= KEY_SIZE * 2 and #value >= VALUE_SIZE * 2 and u16(key, 4) == RULE_DROPPED then
			dropped = shirudo.hex_u64(value, 0)
		elseif #key >= KEY_SIZE * 2 and #value >= VALUE_SIZE * 2 then
			local op = u16(key, 6)
			records[#records + 1] = {
				tgid = u32(key, 0),
				rule = u16(key, 4),
				op = OPS[op] or op,
				count = shirudo.hex_u64(value, 0),
				first_ns = shirudo.hex_u64(value, 8),
				last_ns = shirudo.hex_u64(value, 16),
				pid = u32(value, 24),
				uid = u32(value, 28),
				enforced = byte_at(value, 32) == 1,
				comm = cstring(value, 40, 16),
				target = cstring(value, 56, 64),
			}
		end
	end
	return {
		schema = 1,
		upatch = input.upatch,
		map = input.map,
		time_unix_nano = input.timeUnixNano,
		truncated = data.truncated == true,
		entries = data.n_entries,
		dropped = dropped,
		events = records,
	}
end
