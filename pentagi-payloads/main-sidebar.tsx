import {
    Bot,
    ChevronRight,
    CircleHelp,
    FolderKanban,
    History,
    LayoutDashboard,
    Settings,
    Shield,
    SquareTerminal,
    type LucideIcon
} from 'lucide-react';
import { NavLink, useLocation } from 'react-router-dom';

import {
    Sidebar,
    SidebarContent,
    SidebarFooter,
    SidebarGroup,
    SidebarGroupLabel,
    SidebarHeader,
    SidebarMenu,
    SidebarMenuButton,
    SidebarMenuItem,
    SidebarMenuSub,
    SidebarMenuSubButton,
    SidebarMenuSubItem,
    SidebarRail
} from '@/components/ui/sidebar';
import { useFlows } from '@/hooks/use-flows';
import { useHealth } from '@/hooks/use-health';
import { useUser } from '@/hooks/use-user';
import { cn } from '@/lib/utils';
import { useState } from 'react';
import {
    Collapsible,
    CollapsibleContent,
    CollapsibleTrigger
} from '@/components/ui/collapsible';
import { Badge } from '@/components/ui/badge';

// This is sample data.
const data = {
    navMain: [
        {
            title: 'Dashboard',
            url: '/',
            icon: LayoutDashboard,
            isActive: true
        },
        {
            title: 'Flows',
            url: '/flows',
            icon: FolderKanban
        },
        {
            title: 'History',
            url: '/history',
            icon: History
        },
        {
            title: 'Agents',
            url: '/agents',
            icon: Bot
        },
        {
            title: 'Payloads',
            url: '/payloads',
            icon: Shield
        },
        {
            title: 'Settings',
            url: '/settings',
            icon: Settings
        }
    ]
};

function StatusBadge() {
    const { data: health } = useHealth();

    if (!health) return null;

    const isHealthy =
        health?.status === 'healthy' || health?.status === 'degraded';

    return (
        <Badge
            variant="outline"
            className={cn(
                'ml-auto text-xs',
                isHealthy
                    ? 'border-green-500 text-green-500'
                    : 'border-red-500 text-red-500'
            )}
        >
            {health?.status === 'healthy'
                ? 'Online'
                : health?.status === 'degraded'
                  ? 'Degraded'
                  : 'Offline'}
        </Badge>
    );
}

function UserInfo() {
    const { data: user } = useUser();

    if (!user) return null;

    return (
        <div className="flex items-center gap-2 px-2 py-1.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary text-primary-foreground">
                {user.username?.charAt(0).toUpperCase() || 'U'}
            </div>
            <div className="flex flex-col">
                <span className="text-sm font-medium">{user.username}</span>
                <span className="text-xs text-muted-foreground">
                    {user.email}
                </span>
            </div>
        </div>
    );
}

function FlowsList() {
    const { data: flows } = useFlows();
    const location = useLocation();

    if (!flows?.length) return null;

    return (
        <SidebarMenuSub>
            {flows.slice(0, 5).map((flow) => (
                <SidebarMenuSubItem key={flow.id}>
                    <SidebarMenuSubButton
                        asChild
                        isActive={location.pathname === `/flows/${flow.id}`}
                    >
                        <NavLink to={`/flows/${flow.id}`}>
                            <span className="truncate">{flow.title}</span>
                        </NavLink>
                    </SidebarMenuSubButton>
                </SidebarMenuSubItem>
            ))}
        </SidebarMenuSub>
    );
}

export function MainSidebar() {
    const location = useLocation();
    const [isFlowsOpen, setIsFlowsOpen] = useState(true);

    return (
        <Sidebar collapsible="icon" variant="sidebar">
            <SidebarHeader>
                <SidebarMenu>
                    <SidebarMenuItem>
                        <SidebarMenuButton size="lg" asChild>
                            <NavLink to="/">
                                <div className="flex aspect-square size-8 items-center justify-center rounded-lg bg-sidebar-primary text-sidebar-primary-foreground">
                                    <SquareTerminal className="size-4" />
                                </div>
                                <div className="grid flex-1 text-left text-sm leading-tight">
                                    <span className="truncate font-semibold">
                                        PentAGI
                                    </span>
                                    <span className="truncate text-xs">
                                        Enterprise
                                    </span>
                                </div>
                            </NavLink>
                        </SidebarMenuButton>
                    </SidebarMenuItem>
                </SidebarMenu>
            </SidebarHeader>
            <SidebarContent>
                <SidebarGroup>
                    <SidebarGroupLabel>Platform</SidebarGroupLabel>
                    <SidebarMenu>
                        {data.navMain.map((item) => (
                            <SidebarMenuItem key={item.title}>
                                {item.title === 'Flows' ? (
                                    <Collapsible
                                        open={isFlowsOpen}
                                        onOpenChange={setIsFlowsOpen}
                                        className="group/collapsible"
                                    >
                                        <CollapsibleTrigger asChild>
                                            <SidebarMenuButton
                                                tooltip={item.title}
                                                isActive={location.pathname.startsWith(
                                                    item.url
                                                )}
                                            >
                                                {item.icon && (
                                                    <item.icon />
                                                )}
                                                <span>{item.title}</span>
                                                <ChevronRight className="ml-auto transition-transform group-data-[state=open]/collapsible:rotate-90" />
                                            </SidebarMenuButton>
                                        </CollapsibleTrigger>
                                        <CollapsibleContent>
                                            <FlowsList />
                                        </CollapsibleContent>
                                    </Collapsible>
                                ) : (
                                    <SidebarMenuButton
                                        asChild
                                        isActive={
                                            location.pathname === item.url ||
                                            location.pathname.startsWith(
                                                item.url + '/'
                                            )
                                        }
                                        tooltip={item.title}
                                    >
                                        <NavLink to={item.url}>
                                            {item.icon && <item.icon />}
                                            <span>{item.title}</span>
                                        </NavLink>
                                    </SidebarMenuButton>
                                )}
                            </SidebarMenuItem>
                        ))}
                    </SidebarMenu>
                </SidebarGroup>
            </SidebarContent>
            <SidebarFooter>
                <SidebarMenu>
                    <SidebarMenuItem>
                        <UserInfo />
                    </SidebarMenuItem>
                    <SidebarMenuItem>
                        <SidebarMenuButton asChild>
                            <NavLink to="/help">
                                <CircleHelp />
                                <span>Help</span>
                            </NavLink>
                        </SidebarMenuButton>
                    </SidebarMenuItem>
                    <SidebarMenuItem>
                        <div className="flex items-center px-2 py-1.5">
                            <StatusBadge />
                        </div>
                    </SidebarMenuItem>
                </SidebarMenu>
            </SidebarFooter>
            <SidebarRail />
        </Sidebar>
    );
}
