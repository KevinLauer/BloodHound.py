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
import codecs
import json
import os

from bloodhound.enumeration.metadata import dumps

MAX_ENTRIES = 40000

class OutputWorker(object):
    # Set with --prettyprint
    pretty_print = False

    @staticmethod
    def get_indent_level():
        """
        The JSON output is indented with --prettyprint or if the logging level is DEBUG
        """
        if OutputWorker.pretty_print or logging.getLogger().getEffectiveLevel() == logging.DEBUG:
            return 1
        return None

    @staticmethod
    def add_objects(objects, enumtype, filename, methods=0):
        """
        Add objects to an output file that was already written by one of the workers
        below, or create the file if it does not exist yet.
        """
        data = ','.join(json.dumps(obj, indent=OutputWorker.get_indent_level()) for obj in objects)
        if not os.path.exists(filename):
            with codecs.open(filename, 'w', 'utf-8') as out:
                out.write('{"data":[%s],"meta":%s}' % (data, dumps(enumtype, len(objects), methods)))
            return
        with open(filename, 'rb+') as out:
            # The file ends with the metadata, which is written by the workers.
            # Read the last part of the file to replace it.
            out.seek(0, os.SEEK_END)
            size = out.tell()
            out.seek(max(0, size - 4096))
            tail = out.read()
            marker = tail.rfind(b'],"meta":')
            meta = json.loads(tail[marker + len(b'],"meta":'):-1].decode('utf-8'))
            meta['count'] += len(objects)
            # Only add a separator if there is already data in the file
            if not tail[:marker].rstrip().endswith(b'['):
                data = ',' + data
            out.seek(size - len(tail) + marker)
            out.truncate()
            out.write(('%s],"meta":%s}' % (data, json.dumps(meta))).encode('utf-8'))

    @staticmethod
    def write_worker(result_q, computers_filename, methods=0):
        """
            Worker to write the results from the results_q to the given files.
        """

      
        computers_out = codecs.open(computers_filename, 'w', 'utf-8')
        filenumber = 0

        indent_level = OutputWorker.get_indent_level()

        # Write start of the json file
        computers_out.write('{"data":[')
        num_computers = 0
        current_num_computers = 0

        while True:
            obj = result_q.get()

            if obj is None:
                logging.debug('Write worker obtained a None value, exiting')
                break

            objtype, data = obj
            if objtype == 'computer':
                if current_num_computers != 0:
                    computers_out.write(',')
                try:
                    encoded_computer = json.dumps(data, indent=indent_level)
                    computers_out.write(encoded_computer)
                except TypeError:
                    logging.error('Data error {0}, could not convert data to json'.format(repr(data)))
                    computers_out.write('{}')
                num_computers += 1
                current_num_computers += 1
            else:
                logging.warning("Type is %s this should not happen", objtype)

            result_q.task_done()
            # Loop file if it gets too big
            if num_computers % MAX_ENTRIES == 0 and num_computers > 0:
                logging.debug('Rotating output file %s', computers_filename)
                computers_out.write('],"meta":' + dumps('computers', current_num_computers, methods) + '}')
                computers_out.close()
                filenumber += 1
                new_filename = computers_filename.replace('.json', '_%02d.json' % filenumber)
                computers_out = codecs.open(new_filename, 'w', 'utf-8')
                current_num_computers = 0
                computers_out.write('{"data":[')


        logging.debug('Write worker is done, closing files')
        # Write metadata manually
        computers_out.write('],"meta":' + dumps('computers', current_num_computers, methods) + '}')
        computers_out.close()
        result_q.task_done()

    @staticmethod
    def membership_write_worker(result_q, enumtype, filename, methods=0):
        """
            Worker to write the results from the results_q to the given file.
            This is for both users and groups
        """
        try:
            membership_out = codecs.open(filename, 'w', 'utf-8')
            filenumber = 0
        except:
            logging.warning('Could not write file: %s', filename)
            result_q.task_done()
            return

        indent_level = OutputWorker.get_indent_level()

        # Write start of the json file
        membership_out.write('{"data":[')
        num_members = 0
        current_num_members = 0
        while True:
            data = result_q.get()

            if data is None:
                break

            if current_num_members != 0:
                membership_out.write(',')
            try:
                encoded_member = json.dumps(data, indent=indent_level)
                membership_out.write(encoded_member)
            except TypeError:
                logging.error('Data error {0}, could not convert data to json'.format(repr(data)))
                membership_out.write('{}')
            num_members += 1
            current_num_members += 1

            result_q.task_done()
            # Loop file if it gets too big
            if num_members % MAX_ENTRIES == 0 and num_members > 0:
                logging.debug('Rotating output file %s', filename)
                membership_out.write('],"meta":' + dumps(enumtype, current_num_members, methods) + '}')
                membership_out.close()
                filenumber += 1
                new_filename = filename.replace('.json', '_%02d.json' % filenumber)
                membership_out = codecs.open(new_filename, 'w', 'utf-8')
                current_num_members = 0
                membership_out.write('{"data":[')

        logging.info('Found %d %s', num_members, enumtype)
        # Write metadata manually
        membership_out.write('],"meta":' + dumps(enumtype, current_num_members, methods) + '}')
        membership_out.close()
        result_q.task_done()
