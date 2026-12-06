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

-- One slot of n bytes, or nil when hex is shorter. shirudo.page_slots
-- decodes the hex in C and every field read below is one C call: a full map
-- (4096 entries) decodes well inside Shirudo's decoder instruction limit,
-- which reading the hex byte by byte in Lua exceeded.
local function slot(hex, n)
	if #hex < n * 2 then
		return nil
	end
	return shirudo.page_slots({ data_hex = string.sub(hex, 1, n * 2) }, n)[1]
end

function decode(input)
	local records = {}
	local dropped = nil
	local data = input.data or {}
	for _, entry in ipairs(data.entries or {}) do
		local key = slot(entry.key_hex or "", KEY_SIZE)
		local value = slot(entry.value_hex or "", VALUE_SIZE)
		if key and value and key:u16(4) == RULE_DROPPED then
			dropped = value:u64(0)
		elseif key and value then
			local op = key:u16(6)
			records[#records + 1] = {
				tgid = key:u32(0),
				rule = key:u16(4),
				op = OPS[op] or op,
				count = value:u64(0),
				first_ns = value:u64(8),
				last_ns = value:u64(16),
				pid = value:u32(24),
				uid = value:u32(28),
				enforced = value:u8(32) == 1,
				comm = value:cstring(40, 16),
				target = value:cstring(56, 64),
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
