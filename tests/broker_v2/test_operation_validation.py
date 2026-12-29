"""Argument-only acceptance and limits; this suite executes no device code."""
import base64
import copy
import json
from pathlib import Path
import unittest

from broker_v2.operation_validation import MAX_FILE, OPERATIONS, path, validate

VECTORS = json.loads((Path(__file__).parent / 'fixtures/operation_vectors.json').read_text())


class OperationValidationTests(unittest.TestCase):
    def test_exact_thirteen_operation_surface_and_frozen_normalization_vectors(self):
        self.assertEqual(len(OPERATIONS), 13)
        self.assertEqual({row['operation'] for row in VECTORS['rows']}, OPERATIONS)
        for row in VECTORS['rows']:
            args = copy.deepcopy(row['request']['arguments'])
            original = copy.deepcopy(args)
            with self.subTest(operation=row['operation'], args=args):
                self.assertEqual(validate(row['operation'], args), row['normalized_arguments'])
                self.assertEqual(args, original)

    def test_unsupported_operations_and_extra_or_missing_fields_are_rejected(self):
        for operation in ('program_start', 'system', 'file_list', 'file_stat',
                          'local_user_create_standard', 'local_user_disable',
                          'visual_input', 'mouse_click', 'send_message', None, []):
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                validate(operation, {})
        for row in VECTORS['rows']:
            original = row['request']['arguments']
            for field in ('owner_id', 'device_id', 'grant_id', 'model', 'shell'):
                args = {**original, field: 'spoofed'}
                with self.subTest(operation=row['operation'], field=field), self.assertRaises(ValueError):
                    validate(row['operation'], args)
            for field in original:
                args = dict(original)
                del args[field]
                # All supplied vector fields are required; defaults are absent.
                with self.subTest(operation=row['operation'], missing=field), self.assertRaises(ValueError):
                    validate(row['operation'], args)

    def test_ambiguous_paths_and_write_drive_roots_are_rejected(self):
        for value in ('relative.txt', r'\\server\share\x', r'\\?\C:\x',
                      'C:/a/../b', 'C:/a//b', 'C:/a/', 'C:/a./b', 'C:/a /b',
                      'C:/a:file', 'C:/NUL.txt', 'C:/COM1.log', 'C:/a\0b'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                path(value)
        self.assertEqual(path('c:/Fixture/Grüße.txt'), 'C:\\Fixture\\Grüße.txt')
        self.assertEqual(validate('file_read', {'path': 'C:\\'})['path'], 'C:\\')
        for operation in ('file_mkdir', 'file_delete', 'file_copy', 'file_move', 'file_write'):
            row = next(r for r in VECTORS['rows'] if r['operation'] == operation)
            args = {**row['request']['arguments'], 'path': 'C:\\'}
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                validate(operation, args)

    def test_file_read_exact_integer_defaults_and_limits(self):
        self.assertEqual(validate('file_read', {'path': 'c:/x'}),
                         {'path': 'C:\\x', 'offset': 0, 'length': 4096})
        validate('file_read', {'path': 'c:/x', 'offset': 2**40, 'length': 1})
        for field, values in (('offset', (-1, 2**40 + 1, True, 0.5, float('inf'))),
                              ('length', (0, 4097, False, 1.0, float('nan')))):
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    validate('file_read', {'path': 'c:/x', field: value})

    def test_file_content_size_base64_and_expected_revision_limits(self):
        args = {'path': 'c:/x', 'content_base64': base64.b64encode(b'x' * MAX_FILE).decode(),
                'expected_sha256': 'missing'}
        validate('file_write', args)
        args['content_base64'] = base64.b64encode(b'x' * (MAX_FILE + 1)).decode()
        with self.assertRaises(ValueError):
            validate('file_write', args)
        for content in ('not base64!', 'YQ==\n', 12):
            with self.subTest(content=content), self.assertRaises(ValueError):
                validate('file_write', {**args, 'content_base64': content})
        for operation in ('file_read', 'file_copy', 'file_move', 'file_delete'):
            row = next(r for r in VECTORS['rows'] if r['operation'] == operation)
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                validate(operation, {**row['request']['arguments'], 'expected_sha256': 'missing'})

    def test_local_rename_preserves_protected_name_and_sid_guards(self):
        args = {'username': 'AlIce', 'expected_sid': 'S-1-5-21-123-456-789-1001', 'new_username': 'BOB'}
        self.assertEqual(validate('local_user_rename', args),
                         {'username': 'alice', 'expected_sid': args['expected_sid'], 'new_username': 'bob'})
        for field, values in (
                ('username', ('admin', 'Administrator', 'root', 'guest', 'a', 'äuser', 'alice\n')),
                ('new_username', ('ALICE', 'admin', 'b', 'new name', 'bob\n')),
                ('expected_sid', ('S-1-5-21-1-2-3-500', 'S-1-5-21-1-2-3-501',
                                  'S-1-5-21-1-2-3-503', 'S-1-5-21-1-2-3-504',
                                  'S-1-5-18', 'S-1-5-21-1-2-3-1001\n'))):
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    validate('local_user_rename', {**args, field: value})

    def test_process_identity_service_action_and_script_limits(self):
        for pid in (True, 4, 0, -1, 5.0):
            for operation in ('program_close', 'program_kill'):
                with self.subTest(operation=operation, pid=pid), self.assertRaises(ValueError):
                    validate(operation, {'pid': pid, 'start_time': '2026-10-20T00:00:00Z'})
        with self.assertRaises(ValueError):
            validate('program_close', {'pid': 1234, 'start_time': 'yesterday'})
        for action in ('delete', 'restart;rm', True, ['start']):
            with self.subTest(action=action), self.assertRaises(ValueError):
                validate('service_control', {'name': 'ExampleService', 'action': action})
        for name in ('Name With Space', 'service\n', '../service'):
            with self.assertRaises(ValueError):
                validate('service_control', {'name': name, 'action': 'start'})
        self.assertEqual(validate('powershell', {'script': 'x'})['timeout_seconds'], 30)
        validate('powershell', {'script': 'x' * 8000, 'timeout_seconds': 120})
        for args in ({'script': ''}, {'script': 'x' * 8001}, {'script': 'x\0y'},
                     {'script': 'x', 'timeout_seconds': True}, {'script': 'x', 'timeout_seconds': 121}):
            with self.subTest(args=repr(args)[:90]), self.assertRaises(ValueError):
                validate('powershell', args)


if __name__ == '__main__':
    unittest.main()
