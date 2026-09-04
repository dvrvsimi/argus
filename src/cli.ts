#!/usr/bin/env node
import 'dotenv/config';

import { runCli } from './cli-program.js';

process.exitCode = await runCli();
