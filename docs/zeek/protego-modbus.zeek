##! Logs the values of Modbus/TCP read responses for the Protego-CPS Modbus
##! bridge (`protego-cps-bridge modbus`, passive mode; see DEPLOYMENT.md).
##!
##! Zeek only listens: run it on a SPAN or TAP port and nothing is sent to the
##! control network. Each read response (function codes 1 to 4) is written as
##! one JSON line to protego_modbus.log, with the start address taken from the
##! request it answers, since a Modbus response does not repeat it:
##!
##!   {"ts":1764061200.123456,"uid":"CHhAvVGS1DHFjwGM9","server":"10.0.0.5",
##!    "server_port":502,"unit":1,"func":3,"address":100,"quantity":4,
##!    "values":[16968,0,235,1]}
##!
##! "values" holds the registers as unsigned 16-bit numbers, or the coils and
##! discrete inputs as 0 and 1. A response whose request was not seen (the
##! capture started in between, or packets were lost) is not logged.
##!
##! Load it with `zeek -i <interface> protego-modbus.zeek`, or from local.zeek.
##! Zeek's Modbus analyzer looks at TCP port 502; for other ports add
##!   redef ProtegoModbus::extra_ports += { 1502/tcp };

module ProtegoModbus;

export {
    redef enum Log::ID += { LOG };

    type Info: record {
        ts: time &log;
        uid: string &log;
        server: addr &log;
        server_port: count &log;
        unit: count &log;
        func: count &log;
        address: count &log;
        quantity: count &log;
        values: vector of count &log;
    };

    ## More TCP ports to analyze as Modbus, besides 502.
    const extra_ports: set[port] = {} &redef;

    ## How long a read request waits for its response before it is forgotten.
    const request_timeout = 30sec &redef;
}

type Request: record {
    func: count;
    address: count;
    quantity: count;
};

# Read requests not yet answered, by connection and transaction id.
global pending: table[string, count] of Request &create_expire=request_timeout;

event zeek_init()
    {
    Log::create_stream(LOG, [$columns=Info, $path="protego_modbus"]);
    # JSON for this log only, whatever the other logs use.
    local filter = Log::get_filter(LOG, "default");
    filter$config = table(["use_json"] = "T");
    Log::add_filter(LOG, filter);
    if ( |extra_ports| > 0 )
        Analyzer::register_for_ports(Analyzer::ANALYZER_MODBUS, extra_ports);
    }

function remember(c: connection, headers: ModbusHeaders, address: count, quantity: count)
    {
    pending[c$uid, headers$tid] = Request($func=headers$function_code, $address=address,
                                          $quantity=quantity);
    }

function answered(c: connection, headers: ModbusHeaders, values: vector of count)
    {
    if ( [c$uid, headers$tid] !in pending )
        return;
    local request = pending[c$uid, headers$tid];
    delete pending[c$uid, headers$tid];
    if ( request$func != headers$function_code )
        return;
    Log::write(LOG, Info($ts=network_time(), $uid=c$uid, $server=c$id$resp_h,
                         $server_port=port_to_count(c$id$resp_p), $unit=headers$uid,
                         $func=headers$function_code, $address=request$address,
                         $quantity=request$quantity, $values=values));
    }

# Coils and discrete inputs arrive padded to whole bytes: keep what was asked for.
function bits(c: connection, headers: ModbusHeaders, coils: ModbusCoils): vector of count
    {
    local wanted = |coils|;
    if ( [c$uid, headers$tid] in pending && pending[c$uid, headers$tid]$quantity < wanted )
        wanted = pending[c$uid, headers$tid]$quantity;
    local values: vector of count = vector();
    local i = 0;
    while ( i < wanted )
        {
        values += coils[i] ? 1 : 0;
        ++i;
        }
    return values;
    }

event modbus_read_coils_request(c: connection, headers: ModbusHeaders, start_address: count,
                                quantity: count)
    { remember(c, headers, start_address, quantity); }

event modbus_read_discrete_inputs_request(c: connection, headers: ModbusHeaders,
                                          start_address: count, quantity: count)
    { remember(c, headers, start_address, quantity); }

event modbus_read_holding_registers_request(c: connection, headers: ModbusHeaders,
                                            start_address: count, quantity: count)
    { remember(c, headers, start_address, quantity); }

event modbus_read_input_registers_request(c: connection, headers: ModbusHeaders,
                                          start_address: count, quantity: count)
    { remember(c, headers, start_address, quantity); }

event modbus_read_coils_response(c: connection, headers: ModbusHeaders, coils: ModbusCoils)
    { answered(c, headers, bits(c, headers, coils)); }

event modbus_read_discrete_inputs_response(c: connection, headers: ModbusHeaders,
                                           coils: ModbusCoils)
    { answered(c, headers, bits(c, headers, coils)); }

event modbus_read_holding_registers_response(c: connection, headers: ModbusHeaders,
                                             registers: ModbusRegisters)
    { answered(c, headers, registers); }

event modbus_read_input_registers_response(c: connection, headers: ModbusHeaders,
                                           registers: ModbusRegisters)
    { answered(c, headers, registers); }
