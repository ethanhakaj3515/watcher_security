'use client'

import { usePathname } from 'next/navigation'
import type { ModuleSubmenuProps } from '@/lib/modules/submenu-types'
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarMenu,
  SidebarMenuItem,
  SidebarMenuButton,
} from '@/components/ui/sidebar'
import { LayoutDashboard, BookOpen, AlertTriangle, FileSearch, BarChart2, Settings } from 'lucide-react'

const menuItems = [
  { label: 'Overview', path: '/watcher-security', icon: LayoutDashboard },
  { label: 'Playbook Library', path: '/watcher-security/playbooks', icon: BookOpen },
  { label: 'Triage', path: '/watcher-security/triage', icon: AlertTriangle },
  { label: 'Evidence Log', path: '/watcher-security/evidence', icon: FileSearch },
  { label: 'Analytics', path: '/watcher-security/analytics', icon: BarChart2 },
  { label: 'Settings', path: '/watcher-security/settings', icon: Settings },
]

export default function WatcherSecuritySubmenu({ moduleId: _moduleId, module: _module }: ModuleSubmenuProps) {
  const pathname = usePathname()

  return (
    <SidebarGroup>
      <SidebarGroupContent>
        <SidebarMenu>
          {menuItems.map((item) => (
            <SidebarMenuItem key={item.path}>
              <SidebarMenuButton asChild isActive={pathname === item.path}>
                <a href={item.path} className="flex items-center">
                  <item.icon className="mr-2 size-4" />
                  <span>{item.label}</span>
                </a>
              </SidebarMenuButton>
            </SidebarMenuItem>
          ))}
        </SidebarMenu>
      </SidebarGroupContent>
    </SidebarGroup>
  )
}
