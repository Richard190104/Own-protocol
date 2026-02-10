myprotocol = Proto("PKSprotocol", "Custom Protocol")

local f_msg_type = ProtoField.uint8("PKSprotocol.msg_type", "Message Type", base.DEC, {
    [1] = "Handshake",
    [2] = "Message - Text",
    [3] = "ACK",
    [4] = "Message - File bytes",
    [5] = "Keep-alive",
    [6] = "Termination"
})

local f_seq_num = ProtoField.uint32("PKSprotocol.seq_num", "Sequence Number", base.DEC)
local f_ack_num = ProtoField.uint32("PKSprotocol.ack_num", "Acknowledgment Number", base.DEC)
local f_checksum = ProtoField.uint32("PKSprotocol.checksum", "Checksum", base.HEX)
local f_data_length = ProtoField.uint16("PKSprotocol.data_length", "Data Length", base.DEC)
local f_data = ProtoField.string("PKSprotocol.data", "Data")

myprotocol.fields = {f_msg_type, f_seq_num, f_ack_num, f_checksum, f_data_length, f_data}

function myprotocol.dissector(buffer, pinfo, tree)
    if buffer:len() < 13 then return end

    pinfo.cols.protocol = "PKSprotocol"

    local subtree = tree:add(myprotocol, buffer(), "Custom Protocol Data")

    local msg_type = buffer(0, 1):uint()
    local seq_num = buffer(1, 4):uint()
    local ack_num = buffer(5, 4):uint()
    local checksum = buffer(9, 4):uint()
    local data_length = buffer(13, 2):uint()
    local data_start = 15

    subtree:add(f_msg_type, buffer(0, 1))
    subtree:add(f_seq_num, buffer(1, 4))
    subtree:add(f_ack_num, buffer(5, 4))
    subtree:add(f_checksum, buffer(9, 4))
    subtree:add(f_data_length, buffer(13, 2))

    if data_length > 0 and buffer:len() >= (data_start + data_length) then
        local data_field = buffer(data_start, data_length)
        if msg_type == 2 or msg_type == 4 then
            subtree:add(f_data, data_field):set_text("Data: " .. data_field:string())
        elseif msg_type == 3 then
            local ack_value = tonumber(data_field:string())
            local ack_text = (ack_value == 0) and "ACK" or "NACK"
            subtree:add(f_data, data_field):set_text("ACK Type: " .. ack_text)
        elseif msg_type == 1 then
            local handshake_value = data_field:string()
            local handshake_text = (handshake_value == "1") and "Handshake request" or "Handshake ACK"
            subtree:add(f_data, data_field):set_text("Handshake process: " .. handshake_text)
        elseif msg_type == 6 then
            local termination_value = data_field:string()
            local termination_text = (termination_value == "1") and "Termination request" or "Termination ACK"
            subtree:add(f_data, data_field):set_text("Termination process: " .. termination_text)
        elseif msg_type == 5 then

            subtree:add(f_data, data_field):set_text("Keep-alive ")
        else
            subtree:add(f_data, data_field):set_text("Raw Data: " .. data_field:string())
        end
    else
        subtree:add(f_data):set_text("No data or insufficient length")
    end
end

local udp_table = DissectorTable.get("udp.port")
udp_table:add(4000, myprotocol)
