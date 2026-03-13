declare module 'react' {
    export function useState<T>(initialState: T): [T, (value: T | ((prev: T) => T)) => void];
    export function useEffect(effect: () => void | (() => void), deps?: any[]): void;
}

declare module 'react/jsx-runtime' {
    export const jsx: any;
    export const jsxs: any;
    export const Fragment: any;
}

declare module 'react-router-dom' {
    export const useNavigate: any;
}

declare module '@tanstack/react-query' {
    export const useMutation: any;
    export const useQuery: any;
}

declare module '@testing-library/react' {
    export const render: any;
    export const screen: any;
    export const fireEvent: any;
    export const waitFor: any;
}

declare module '@testing-library/jest-dom';

declare module 'sonner' {
    export const toast: any;
}

declare module 'lucide-react' {
    export const Shield: any;
    export const Code: any;
    export const Terminal: any;
    export const Database: any;
    export const Bug: any;
    export const FileCode: any;
    export const Sparkles: any;
    export const Download: any;
    export const Play: any;
    export const AlertTriangle: any;
    export const CheckCircle: any;
    export const FileText: any;
    export const Search: any;
    export const ChevronDown: any;
    export const Loader2: any;
}

declare module '@/components/ui/button' { export const Button: any; }
declare module '@/components/ui/card' {
    export const Card: any;
    export const CardContent: any;
    export const CardDescription: any;
    export const CardHeader: any;
    export const CardTitle: any;
    export const CardFooter: any;
}
declare module '@/components/ui/input' { export const Input: any; }
declare module '@/components/ui/label' { export const Label: any; }
declare module '@/components/ui/textarea' { export const Textarea: any; }
declare module '@/components/ui/select' {
    export const Select: any;
    export const SelectContent: any;
    export const SelectItem: any;
    export const SelectTrigger: any;
    export const SelectValue: any;
}
declare module '@/components/ui/switch' { export const Switch: any; }
declare module '@/components/ui/badge' { export const Badge: any; }
declare module '@/components/ui/tabs' {
    export const Tabs: any;
    export const TabsContent: any;
    export const TabsList: any;
    export const TabsTrigger: any;
}
declare module '@/components/ui/separator' { export const Separator: any; }
declare module '@/components/ui/alert' {
    export const Alert: any;
    export const AlertDescription: any;
}
declare module '@/components/ui/dialog' {
    export const Dialog: any;
    export const DialogContent: any;
    export const DialogDescription: any;
    export const DialogHeader: any;
    export const DialogTitle: any;
}
declare module '@/components/ui/accordion' {
    export const Accordion: any;
    export const AccordionContent: any;
    export const AccordionItem: any;
    export const AccordionTrigger: any;
}
declare module '@/components/ui/scroll-area' { export const ScrollArea: any; }
declare module '@/lib/utils' { export const cn: any; }
declare module '@/lib/graphql' { export const graphqlClient: any; }
declare module '@/graphql/flows' {
    export const GET_FLOWS: any;
    export const GET_FLOW_DETAILS: any;
}

declare namespace JSX {
    interface IntrinsicElements {
        [elemName: string]: any;
    }
}

// Jest type definitions for testing
declare var describe: (name: string, fn: () => void) => void;
declare var test: (name: string, fn: () => void) => void;
declare var it: (name: string, fn: () => void) => void;
declare var expect: any;
declare var jest: any;
declare var beforeEach: (fn: () => void) => void;
declare var afterEach: (fn: () => void) => void;
declare var beforeAll: (fn: () => void) => void;
declare var afterAll: (fn: () => void) => void;
