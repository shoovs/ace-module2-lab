/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafe (input: string): boolean {
  // Decode hex/octal/unicode escapes
  let decoded = input
  let prev
  // Decode up to 5 times to handle nested escaping if any
  for (let i = 0; i < 5; i++) {
    prev = decoded
    decoded = decoded
      .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => {
        try {
          return String.fromCodePoint(parseInt(hex, 16))
        } catch {
          return ''
        }
      })
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\([0-7]{1,3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)))
    if (decoded === prev) break
  }

  const lower = decoded.toLowerCase()
  if (lower.includes('[') || lower.includes(']')) {
    return false
  }

  const forbidden = [
    'constructor',
    '__proto__',
    'prototype',
    'process',
    'require',
    'child_process',
    'exec',
    'spawn',
    'fork',
    'global',
    'function',
    'eval',
    'vm',
    'mainmodule',
    'this',
    'string',
    'fromcharcode',
    'fromcodepoint',
    'atob',
    'btoa',
    'unescape',
    'escape',
    'object',
    'reflect',
    'proxy',
    'symbol',
    'error',
    'arguments',
    'callee',
    'caller',
    'import',
    'system',
    'module',
    'exports'
  ]

  return !forbidden.some(word => lower.includes(word))
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      if (!isSafe(orderLinesData)) {
        res.status(400).json({ status: 'error', data: 'Malicious activity detected.' })
        return
      }
      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
