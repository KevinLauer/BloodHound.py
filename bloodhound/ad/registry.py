####################
#
# Copyright (c) 2018 Fox-IT
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
####################
import logging
import time
from impacket.dcerpc.v5 import rrp

"""
Reading of registry values on remote computers with the Remote Registry protocol
"""

ERROR_FILE_NOT_FOUND = 2
ERROR_PATH_NOT_FOUND = 3
ERROR_ACCESS_DENIED = 5

# Failure reasons, which are the same as the ones used by SharpHound
FAILURE_NOT_CONNECTABLE = 'Target machine was not found or not connectable'
FAILURE_ACCESS_DENIED = 'User does not have the necessary registry rights'

def registry_result(value=None, failure_reason=None):
    """
    Result of a registry read in the output format
    """
    return {
        'Value': value,
        'Collected': failure_reason is None,
        'FailureReason': failure_reason
    }

class RegistrySession(object):
    """
    Reads values from HKEY_LOCAL_MACHINE on a computer over a single connection.
    Uses the SMB connection of the computer object.
    """
    def __init__(self, computer):
        self.computer = computer
        self.dce = None
        self.hklm = None
        self.failure_reason = None

    def __enter__(self):
        binding = r'ncacn_np:%s[\pipe\winreg]' % self.computer.addr
        self.dce = self.computer.dce_rpc_connect(binding, rrp.MSRPC_UUID_RRP)
        if self.dce is None and not self.computer.permanentfailure:
            # The Remote Registry service is started when the pipe is first opened, so try again
            time.sleep(1)
            self.dce = self.computer.dce_rpc_connect(binding, rrp.MSRPC_UUID_RRP)
        if self.dce is None:
            self.failure_reason = FAILURE_NOT_CONNECTABLE
            return self
        try:
            self.hklm = rrp.hOpenLocalMachine(self.dce)['phKey']
        except rrp.DCERPCSessionError as e:
            self.failure_reason = self.get_failure_reason(e)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if self.hklm is not None:
            rrp.hBaseRegCloseKey(self.dce, self.hklm)
        if self.dce is not None:
            self.dce.disconnect()

    @staticmethod
    def get_failure_reason(error):
        if error.get_error_code() == ERROR_ACCESS_DENIED:
            return FAILURE_ACCESS_DENIED
        return str(error)

    def read_value(self, subkey, value_name, default=None):
        """
        Read a value, returns the default value if the key or value does not exist
        """
        if self.hklm is None:
            return registry_result(failure_reason=self.failure_reason)
        try:
            key = rrp.hBaseRegOpenKey(self.dce, self.hklm, subkey)['phkResult']
            try:
                _, value = rrp.hBaseRegQueryValue(self.dce, key, value_name)
            finally:
                rrp.hBaseRegCloseKey(self.dce, key)
        except rrp.DCERPCSessionError as e:
            if e.get_error_code() in (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND):
                return registry_result(default)
            logging.debug('Could not read registry value %s\\%s on %s: %s', subkey, value_name, self.computer.hostname, e)
            return registry_result(failure_reason=self.get_failure_reason(e))
        # String values include the terminating null character
        if isinstance(value, str):
            value = value.rstrip('\x00')
        return registry_result(value)
