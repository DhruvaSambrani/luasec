----------------------------------------------------------------------------
-- LuaSec 1.3.2
--
-- Copyright (C) 2009-2023 PUC-Rio
--
-- Author: Pablo Musa
-- Author: Tomas Guisasola
---------------------------------------------------------------------------

local socket = require("socket")
local ssl    = require("ssl")
local ltn12  = require("ltn12")
local http   = require("socket.http")
local url    = require("socket.url")
local mime   = require("mime")

local try    = socket.try

--
-- Module
--
local _M = {
  _VERSION   = "1.3.2",
  _COPYRIGHT = "LuaSec 1.3.2 - Copyright (C) 2009-2023 PUC-Rio",
  PORT       = 443,
  TIMEOUT    = 60
}

-- TLS configuration
local cfg = {
  protocol = "any",
  options  = {"all", "no_sslv2", "no_sslv3", "no_tlsv1"},
  verify   = "none",
}

--------------------------------------------------------------------
-- Auxiliar Functions
--------------------------------------------------------------------

-- Insert default HTTPS port.
local function default_https_port(u)
   return url.build(url.parse(u, {port = _M.PORT}))
end

-- Convert an URL to a table according to Luasocket needs.
local function urlstring_totable(url, body, result_table)
   url = {
      url = default_https_port(url),
      method = body and "POST" or "GET",
      sink = ltn12.sink.table(result_table)
   }
   if body then
      url.source = ltn12.source.string(body)
      url.headers = {
         ["content-length"] = #body,
         ["content-type"] = "application/x-www-form-urlencoded",
      }
   end
   return url
end

-- Forward calls to the real connection object.
local function reg(conn)
   local mt = getmetatable(conn.sock).__index
   for name, method in pairs(mt) do
      if type(method) == "function" then
         conn[name] = function (self, ...)
                         return method(self.sock, ...)
                      end
      end
   end
end

-- Check if a host matches the no_proxy list
local function should_bypass_proxy(host, no_proxy_str)
    if not no_proxy_str or no_proxy_str == "" then return false end

    -- Normalize host to lower case for comparison
    host = string.lower(host)

    for pattern in string.gmatch(no_proxy_str, "([^,]+)") do
        -- Trim whitespace
        pattern = string.gsub(pattern, "^%s*(.-)%s*$", "%1")
        pattern = string.lower(pattern)

        if pattern == "*" then return true end

        -- Exact match (e.g. "localhost")
        if host == pattern then return true end

        -- Domain suffix match (e.g. ".google.com" matches "mail.google.com")
        if string.sub(pattern, 1, 1) == "." then
            if string.sub(host, -#pattern) == pattern then
                return true
            end
        end
    end
    return false
end

-- Return a function which performs the SSL/TLS connection.
local function tcp(params, custom_create)
   params = params or {}

   -- Apply default TLS settings
   for k, v in pairs(cfg) do
      params[k] = params[k] or v
   end

   -- Force client mode
   params.mode = "client"

   local create = custom_create or params.create or socket.tcp

   -- Determine Proxy
   local proxy_url = params.proxy or http.PROXY
   local proxy = nil

   -- Capture target host for logic
   local target_host = params.host
   local target_port = tonumber(params.port) or _M.PORT

   -- Check NO_PROXY environment variables
   local no_proxy_env = params.noproxy or http.NOPROXY

   if proxy_url then
       -- If host is in no_proxy list, ignore the proxy setting
       if should_bypass_proxy(target_host, no_proxy_env) then
           proxy = nil
       else
           proxy = url.parse(proxy_url)
       end
   end

   return function ()
      local conn = {}
      conn.sock = try(create())

      local st = getmetatable(conn.sock).__index.settimeout
      function conn:settimeout(...)
         return st(self.sock, _M.TIMEOUT)
      end

      function conn:connect(host, port)
         if proxy then
             try(self.sock:connect(proxy.host, proxy.port))

             local msg = "CONNECT " .. target_host .. ":" .. target_port .. " HTTP/1.1\r\n"
             msg = msg .. "Host: " .. target_host .. ":" .. target_port .. "\r\n"

             if proxy.user and proxy.password then
                local auth = mime.b64(proxy.user .. ":" .. proxy.password)
                msg = msg .. "Proxy-Authorization: Basic " .. auth .. "\r\n"
             end
             msg = msg .. "\r\n"

             try(self.sock:send(msg))

             local line, err = try(self.sock:receive())
             local code = string.match(line, "HTTP/%d%.%d (%d%d%d)")

             repeat
                 line, err = try(self.sock:receive())
             until line == "" or line == nil

             if code ~= "200" then 
                 return nil, "proxy connection failed: " .. tostring(code)
             end
         else
             try(self.sock:connect(host, port))
         end

         self.sock = try(ssl.wrap(self.sock, params))
         self.sock:sni(target_host)
         self.sock:settimeout(_M.TIMEOUT)
         try(self.sock:dohandshake())

         reg(self)
         return 1
      end
      return conn
  end
end

--------------------------------------------------------------------
-- Main Function
--------------------------------------------------------------------

local function request(url, body)
  local result_table = {}
  local stringrequest = type(url) == "string"

  if stringrequest then
    url = urlstring_totable(url, body, result_table)
  else
    url.url = default_https_port(url.url)
  end

  local t_url = require("socket.url").parse(url.url)
  url.host = t_url.host
  url.port = t_url.port

  local custom_create = url.create

  url.create = tcp(url, custom_create)
  url.proxy = nil

  local res, code, headers, status = http.request(url)

  if res and stringrequest then
    return table.concat(result_table), code, headers, status
  end
  return res, code, headers, status
end

--------------------------------------------------------------------------------
-- Export module
--

_M.request = request
_M.tcp = tcp

return _M
