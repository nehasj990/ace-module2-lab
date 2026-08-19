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

function decodeEscapes (str: string): string {
  try {
    return str
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\([0-3][0-7]{0,2}|[4-7][0-7]?)/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)))
  } catch (e) {
    return str
  }
}

function hasBracketPropertyAccess (code: string): boolean {
  const regex = /(\w+|\)|\]|\}|"|'|`)\s*\[/g
  let match
  while ((match = regex.exec(code)) !== null) {
    const preceding = match[1]
    const keywords = ['return', 'yield', 'delete', 'typeof', 'void', 'new', 'in', 'instanceof', 'throw', 'case']
    if (!keywords.includes(preceding)) {
      return true
    }
  }
  return false
}

function validateOrderLinesData (code: any): void {
  if (typeof code !== 'string') {
    return
  }

  const decoded = decodeEscapes(code)

  if (decoded.includes('`')) {
    throw new Error('Security Violation: Use of template literals is forbidden')
  }

  const blacklist = [
    'constructor',
    '__proto__',
    'prototype',
    'process',
    'require',
    'module',
    'global',
    'globalThis',
    'Function',
    'child_process',
    'exec',
    'spawn',
    'Reflect',
    'Object',
    'getPrototypeOf',
    'defineProperty',
    'defineProperties',
    'getOwnProperty',
    'this',
    'atob',
    'btoa',
    'Buffer',
    'fromCharCode',
    'fromCodePoint',
    'unescape',
    'decodeURI',
    'decodeURIComponent',
    'concat',
    'split',
    'reverse',
    'join',
    'replace',
    'match',
    'search',
    'slice'
  ]

  const lowerDecoded = decoded.toLowerCase()

  if (lowerDecoded.includes('eval')) {
    const withoutSafeEval = lowerDecoded.replace(/safeeval/g, '')
    if (withoutSafeEval.includes('eval')) {
      throw new Error('Security Violation: Use of forbidden keyword eval')
    }
  }

  for (const word of blacklist) {
    if (lowerDecoded.includes(word.toLowerCase())) {
      throw new Error(`Security Violation: Use of forbidden keyword ${word}`)
    }
  }

  if (hasBracketPropertyAccess(decoded)) {
    throw new Error('Security Violation: Bracket property access is forbidden')
  }

  const computedPropertyRegex = /\[[^\]]+\]\s*[:\(]/
  if (computedPropertyRegex.test(decoded)) {
    throw new Error('Security Violation: Computed properties are forbidden')
  }

  const computedPropertyStartRegex = /\{\s*\[/
  if (computedPropertyStartRegex.test(decoded)) {
    throw new Error('Security Violation: Computed properties are forbidden')
  }
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        validateOrderLinesData(orderLinesData)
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
