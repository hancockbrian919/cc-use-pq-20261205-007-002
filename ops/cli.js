import { createPrivateKey, createPublicKey } from 'node:crypto';
import { openSync, closeSync, fstatSync, readSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { ask } from '../dns/client.js';
import { launchProfiles } from '../dns/transport.js';
import { signLease, signPolicy } from '../policy/document.js';
import { check, id, MAX_SERIAL, MAX_MILLIS, textNumber } from '../policy/shape.js';
import { openManagedTerminal } from '../station/managed.js';
import { createStation } from '../station/service.js';

const string = { type: 'string' };
const stationOptions = { database: string, station: string, 'public-key': string };
const stationFields = Object.keys(stationOptions);

function readBounded(path, cap) {
  const handle = openSync(path, 'r');
  try {
    const stat = fstatSync(handle);
    check(stat.isFile() && stat.size <= cap, 'invalid_file', 'Input must be a regular file within the allowed size');
    const bytes = Buffer.alloc(stat.size + 1);
    let end = 0;
    while (end < bytes.length) {
      const count = readSync(handle, bytes, end, bytes.length - end);
      if (!count) {
        break;
      }
      end += count;
    }
    check(end === stat.size, 'file_changed', 'Input length changed while reading');
    return bytes.subarray(0, end);
  } finally {
    closeSync(handle);
  }
}

function jsonFile(path) {
  const data = readBounded(path, 512 * 1024);
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data));
}

function flags(args, options, mandatory) {
  const { values } = parseArgs({ args, options });
  for (const field of mandatory) {
    check(values[field], 'missing_argument', `Provide --${field}`);
  }
  return values;
}

function integer(value, min, max, place) {
  return textNumber(value, min, max, place);
}

const serial = (value, place = 'serial') => integer(value, 1, MAX_SERIAL, place);
const time = (value, place) => integer(value, 1, MAX_MILLIS, place);

function output(value) {
  process.stdout.write(JSON.stringify(value) + '\n');
}

function stationFor(values) {
  return createStation({
    database: values.database, name: values.station,
    key: createPublicKey(readBounded(values['public-key'], 8192)),
  });
}

const tasks = {
  stage: {
    options: { input: string }, mandatory: ['input'],
    run: (station, args) => station.stage(jsonFile(args.input)),
  },
  activate: {
    options: { serial: string, expects: string }, mandatory: ['serial', 'expects'],
    run: (station, args) => station.activate({
      serial: serial(args.serial),
      expectedActive: args.expects === 'none' ? null : serial(args.expects, 'expects'),
    }),
  },
  withdraw: {
    options: { serial: string, reason: string }, mandatory: ['serial', 'reason'],
    run: (station, args) => station.withdraw({ serial: serial(args.serial), reason: args.reason }),
  },
  status: { options: {}, mandatory: [], run: (station) => station.status() },
  changes: {
    options: { after: string, limit: string }, mandatory: [],
    run: (station, args) => station.changes(integer(args.after ?? '0', 0, Number.MAX_SAFE_INTEGER, 'after'),
      integer(args.limit ?? '25', 1, 100, 'limit')),
  },
  counters: {
    options: { from: string, through: string, profile: string }, mandatory: ['from', 'through'],
    run: (station, args) => station.counters(time(args.from, 'from'), time(args.through, 'through'), args.profile),
  },
  preview: {
    options: { at: string }, mandatory: ['at'],
    run: (station, args) => station.preview(time(args.at, 'at')),
  },
  revision: {
    options: { serial: string }, mandatory: ['serial'],
    run: (station, args) => station.revision(serial(args.serial)),
  },
  explain: {
    options: { name: string, profile: string, type: string }, mandatory: ['name', 'profile'],
    run: (station, args) => station.explain({
      name: args.name.toLowerCase(), profile: args.profile, type: integer(args.type ?? '1', 1, 65535, 'type'),
    }),
  },
  audit: {
    options: {}, mandatory: [],
    run(station) {
      const result = station.audit();
      if (!result.consistent) {
        process.exitCode = 1;
      }
      return result;
    },
  },
  'notice-draft': {
    options: { 'base-serial': string, serial: string, input: string }, mandatory: ['base-serial', 'serial', 'input'],
    run: (station, args) => station.notice.draft({
      ...jsonFile(args.input), baseSerial: serial(args['base-serial']), serial: serial(args.serial),
    }),
  },
  'notice-publish': {
    options: { input: string }, mandatory: ['input'],
    run: (station, args) => station.notice.publish(jsonFile(args.input)),
  },
  'notice-list': { options: {}, mandatory: [], run: (station) => station.notice.list() },
  'notice-current': { options: {}, mandatory: [], run: (station) => station.notice.current() },
};

function admin(command, args) {
  const task = tasks[command];
  const options = flags(args, { ...stationOptions, ...task.options }, [...stationFields, ...task.mandatory]);
  const station = stationFor(options);
  try {
    output(task.run(station, options));
  } finally {
    station.close();
  }
}

function listener(value) {
  const parts = value.split(':');
  check(parts.length === 2, 'invalid_listener', 'Use profile:port');
  return { profile: id(parts[0], 'listener profile'), port: integer(parts[1], 0, 65535, 'listener port') };
}

async function serve(args) {
  const options = flags(args, { ...stationOptions, listen: { ...string, multiple: true } },
    [...stationFields, 'listen']);
  const station = stationFor(options);
  let network;
  try {
    network = await launchProfiles(station, options.listen.map(listener));
    output({ station: options.station, endpoints: network.endpoints });
  } catch (error) {
    station.close();
    throw error;
  }
  const interval = setInterval(() => {
    try {
      station.flush();
    } catch (error) {
      console.error(error.message);
    }
  }, 2000);
  const stop = async () => {
    process.removeListener('SIGTERM', stop);
    process.removeListener('SIGINT', stop);
    clearInterval(interval);
    try {
      await network.close();
      station.close();
    } catch (error) {
      console.error(error.message);
      process.exitCode = 1;
    }
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

async function query(args) {
  const values = flags(args, { port: string, name: string, type: string, edns: string, transport: string }, ['port', 'name']);
  output(await ask({
    port: integer(values.port, 1, 65535, 'port'),
    name: values.name,
    type: integer(values.type ?? '1', 1, 65535, 'type'),
    max: values.edns === undefined ? null : integer(values.edns, 512, 65535, 'edns'),
    transport: values.transport,
  }));
}

function sign(args) {
  const values = flags(args, { input: string, 'private-key': string, kind: string },
    ['input', 'private-key']);
  const key = createPrivateKey(readBounded(values['private-key'], 8192));
  const input = jsonFile(values.input);
  if (values.kind === 'notice') {
    // `notice-draft` emits `{ document, digest }`; accept either that wrapper
    // or a bare signed-body for hand-written emergency notices.
    output(signLease(input.document ?? input, key));
  } else {
    output(signPolicy(input, key));
  }
}

const terminalOptions = {
  'terminal-database': string, terminal: string, station: string, 'public-key': string,
};
function terminalFor(values) {
  check(values['terminal-database'], 'missing_argument', 'Provide --terminal-database');
  return openManagedTerminal({
    database: values['terminal-database'], name: values.terminal ?? 'terminal',
    station: values.station,
    key: createPublicKey(readBounded(values['public-key'], 8192)),
  });
}

function withTerminal(args, action) {
  const values = flags(args, { ...terminalOptions, input: string, profile: string,
    name: string, revision: string, id: string, at: string },
  ['terminal-database', 'terminal', 'station', 'public-key']);
  const terminal = terminalFor(values);
  if (values.at !== undefined) {
    terminal.setClock(time(values.at, 'at'));
  }
  try {
    output(action(terminal, values));
  } finally {
    terminal.close();
  }
}

const terminalTasks = {
  'terminal-observe': (terminal, args) => terminal.remember({ ...jsonFile(args.input) }),
  'terminal-use': (terminal, args) => terminal.checkUse({
    station: args.station, revision: serial(args.revision), profile: id(args.profile, 'profile'),
    name: args.name.toLowerCase(), id: args.id === undefined ? undefined
      : integer(args.id, 1, Number.MAX_SAFE_INTEGER, 'id'),
  }),
  'terminal-notice': (terminal, args) => terminal.acceptNotice(jsonFile(args.input)),
  'terminal-basis': (terminal, args) => terminal.basis({
    station: args.station, revision: serial(args.revision), profile: id(args.profile, 'profile'),
    name: args.name.toLowerCase(), id: args.id === undefined ? undefined
      : integer(args.id, 1, Number.MAX_SAFE_INTEGER, 'id'),
  }),
  'terminal-cache': (terminal) => terminal.cached(),
  'terminal-notices': (terminal) => terminal.received(),
  'terminal-uses': (terminal) => terminal.uses(),
};

try {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === '--help') {
    process.stdout.write('展区 DNS 解析台: serve | sign | query | stage | activate | withdraw | status | changes | counters | preview | revision | explain | audit | notice-draft | notice-publish | notice-list | notice-current | terminal-observe | terminal-use | terminal-notice | terminal-basis | terminal-cache | terminal-notices | terminal-uses\n');
  } else if (command === 'serve') {
    await serve(args);
  } else if (command === 'query') {
    await query(args);
  } else if (command === 'sign') {
    sign(args);
  } else if (Object.hasOwn(terminalTasks, command)) {
    withTerminal(args, terminalTasks[command]);
  } else if (Object.hasOwn(tasks, command)) {
    admin(command, args);
  } else {
    throw new Error('Unknown station command');
  }
} catch (error) {
  process.stderr.write(`${error.code ? error.code + ': ' : ''}${error.message}\n`);
  process.exitCode = 1;
}
