import { describe, expect, it } from 'vitest'
import { createDefaultVisitorForm } from '../src/types/proxy-form'
import {
  formToStoreVisitor,
  storeVisitorToForm,
} from '../src/types/proxy-converters'
import type { VisitorType } from '../src/types/constants'

// The visitor types this fork adds on top of stcp, sudp and xtcp.
const visitorForm = (type: VisitorType) =>
  Object.assign(createDefaultVisitorForm(), {
    name: 'visitor',
    type,
    pluginType: 'virtual_net',
    pluginDestinationIP: '192.0.2.10',
    bindPort: 6000,
  })

describe('combined visitor converters', () => {
  it.each(['stcp+sudp', 'xtcp+xudp'] as const)(
    'keeps virtual_net for %s visitors',
    (type) => {
      const stored = formToStoreVisitor(visitorForm(type))
      expect(stored[type]).toMatchObject({
        plugin: { type: 'virtual_net', destinationIP: '192.0.2.10' },
      })
      expect(storeVisitorToForm(stored)).toMatchObject({
        type,
        pluginType: 'virtual_net',
        pluginDestinationIP: '192.0.2.10',
      })
    },
  )

  it('does not serialize virtual_net for XUDP visitors', () => {
    expect(formToStoreVisitor(visitorForm('xudp')).xudp).toEqual({
      bindPort: 6000,
    })
  })

  it.each(['xtcp', 'xudp', 'xtcp+xudp'] as const)(
    'keeps the hole punching options for %s visitors',
    (type) => {
      const form = Object.assign(visitorForm(type), {
        protocol: 'kcp',
        keepTunnelOpen: true,
        maxRetriesAnHour: 5,
      })
      expect(formToStoreVisitor(form)[type]).toMatchObject({
        protocol: 'kcp',
        keepTunnelOpen: true,
        maxRetriesAnHour: 5,
      })
    },
  )
})
